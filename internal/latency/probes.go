package latency

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"
	"zjdns/config"
	zdnsutil "zjdns/internal/dnsutil"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// Probe buffer and payload sizes.
const (
	probeUDPReadBufSize  = 512  // UDP probe read buffer
	probeICMPDataSize    = 56   // ICMP echo data payload
	probeICMPReadBufSize = 1500 // ICMP response read buffer
)

// errHTTPPoolClosed is returned when the HTTP client pool has been shut down.
var errHTTPPoolClosed = errors.New("http client pool closed")

// icmpBufPool reuses ICMP read buffers to avoid per-probe 1500-byte allocations.
var icmpBufPool = sync.Pool{
	New: func() any {
		buf := make([]byte, probeICMPReadBufSize)
		return &buf
	},
}

// measureIPLatency probes a single IP using the configured steps and returns
// the estimated service latency: the successful step's own duration plus a
// bounded penalty per failed step. The ctx is the caller-supplied context
// checked during long-running operations.
func measureIPLatency(ctx context.Context, ip net.IP, steps []config.LatencyProbeStep, httpPool *httpClientPool) time.Duration {
	if ip == nil || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() {
		return time.Duration(math.MaxInt64)
	}

	return measureSteps(steps, func(step config.LatencyProbeStep, stepTimeout time.Duration) error {
		stepCtx, cancel := context.WithTimeout(ctx, stepTimeout)
		err := probeAddress(stepCtx, ip, step, httpPool)
		cancel()
		return err
	})
}

// measureSteps walks the probe-step ladder and returns the latency estimate
// for the first successful step: that step's own duration plus
// DefaultLatencyProbeFailedStepPenalty per failed step before it.  All steps
// failing returns MaxInt64 (unprobed).
func measureSteps(steps []config.LatencyProbeStep, probe func(config.LatencyProbeStep, time.Duration) error) time.Duration {
	penalty := time.Duration(0)
	for _, step := range steps {
		stepTimeout := time.Duration(step.Timeout) * time.Millisecond
		if stepTimeout <= 0 {
			stepTimeout = config.DefaultLatencyProbeTimeout
		}

		start := time.Now()
		if probe(step, stepTimeout) == nil {
			return penalty + time.Since(start)
		}
		penalty += config.DefaultLatencyProbeFailedStepPenalty
	}

	return time.Duration(math.MaxInt64)
}

func probeAddress(ctx context.Context, ip net.IP, step config.LatencyProbeStep, httpPool *httpClientPool) error {
	switch step.Protocol {
	case config.ProtoPing:
		return probeICMP(ctx, ip)
	case config.ProtoTCP:
		port := step.Port
		if port <= 0 {
			port = config.DefaultProbePortHTTP
		}
		return probeTCP(ctx, ip, port)
	case config.ProtoUDP:
		port := step.Port
		if port <= 0 {
			port = config.DefaultProbePortDNS
		}
		return probeUDP(ctx, ip, port)
	case config.ProtoDNS, config.ProtoDNSTCP:
		port := step.Port
		if port <= 0 {
			port = config.DefaultProbePortDNS
		}
		return probeDNSQuery(ctx, ip, port, step.Protocol == config.ProtoDNSTCP)
	case config.ProtoHTTP:
		port := step.Port
		if port <= 0 {
			port = config.DefaultProbePortHTTP
		}
		return probeHTTP(ctx, ip, port, false, false, httpPool)
	case config.ProtoHTTPS:
		port := step.Port
		if port <= 0 {
			port = config.DefaultProbePortHTTPS
		}
		return probeHTTP(ctx, ip, port, true, false, httpPool)
	case config.ProtoHTTP3:
		port := step.Port
		if port <= 0 {
			port = config.DefaultProbePortHTTPS
		}
		return probeHTTP(ctx, ip, port, true, true, httpPool)
	default:
		return fmt.Errorf("unsupported probe protocol: %s", step.Protocol)
	}
}

func probeTCP(ctx context.Context, ip net.IP, port int) error {
	addr := net.JoinHostPort(ip.String(), strconv.Itoa(port))
	dialer := net.Dialer{}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	_ = conn.Close() // _ = error: probe socket cleanup
	return nil
}

func probeUDP(ctx context.Context, ip net.IP, port int) error {
	addr := net.JoinHostPort(ip.String(), strconv.Itoa(port))
	dialer := net.Dialer{}
	conn, err := dialer.DialContext(ctx, "udp", addr)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }() // _ = error: best-effort cleanup close

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline) // _ = error: deadline advisory — best-effort IO bound // _ = error: deadline advisory, benign on closed conn
	}

	// Send a single-byte datagram — valid per RFC 768 and
	// universally applicable regardless of the target service. The Read
	// returns either a response from the service or an error — an ICMP
	// port-unreachable manifests as a read error and fails the step.
	if _, err := conn.Write([]byte{0}); err != nil {
		return err
	}

	buffer := make([]byte, probeUDPReadBufSize)
	_, err = conn.Read(buffer)
	return err
}

// probeDNSQuery sends a real DNS query for the root zone over UDP or TCP
// (RFC 1035 §4.2.1/§4.2.2) and returns once a response (QR=1) with a matching
// message ID arrives (RFC 5452 §4.2). Any DNS response — NOERROR, NXDOMAIN,
// REFUSED, SERVFAIL — proves the target answers DNS; only a timeout, a
// transport error, or an unpackable/mismatched datagram fails the probe.
func probeDNSQuery(ctx context.Context, ip net.IP, port int, tcp bool) error {
	query := new(dns.Msg)
	dnsutil.SetQuestion(query, ".", dns.TypeA) // assigns a random message ID
	if err := query.Pack(); err != nil {
		return err
	}

	network := "udp"
	if tcp {
		network = "tcp"
	}
	addr := net.JoinHostPort(ip.String(), strconv.Itoa(port))
	dialer := net.Dialer{}
	conn, err := dialer.DialContext(ctx, network, addr)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }() // _ = error: best-effort cleanup close

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline) // _ = error: deadline advisory — best-effort IO bound // _ = error: deadline advisory, benign on closed conn
	}

	if tcp {
		// RFC 1035 §4.2.2 framing (2-byte length prefix) handled by dnsutil.
		if err := zdnsutil.WriteTCPMsg(conn, query); err != nil {
			return err
		}
		resp, err := zdnsutil.ReadTCPMsg(conn)
		if err != nil {
			return err
		}
		if !resp.Response || resp.ID != query.ID {
			return fmt.Errorf("DNS response mismatch: QR=%t ID=%d, want QR=true ID=%d", resp.Response, resp.ID, query.ID)
		}
		return nil
	}

	// UDP datagrams carry the bare message — strip Msg.Data's prefix.
	if _, err := conn.Write(query.Data[dns.MsgPrefixSize:]); err != nil {
		return err
	}
	buffer := make([]byte, dns.MsgPrefixSize+probeUDPReadBufSize)
	for {
		// Check context cancellation on each iteration.
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		n, err := conn.Read(buffer[dns.MsgPrefixSize:])
		if err != nil {
			return err
		}
		resp := new(dns.Msg)
		resp.Data = buffer[:dns.MsgPrefixSize+n]
		binary.BigEndian.PutUint16(resp.Data, uint16(n)) //nolint:gosec // G115: DNS datagram — protocol-bounded uint16
		if err := resp.Unpack(); err != nil {
			continue // garbage datagram — keep reading
		}
		if !resp.Response || resp.ID != query.ID {
			continue // not a response to our query (QR=0 or ID mismatch) — keep reading
		}
		return nil
	}
}

func probeICMP(ctx context.Context, ip net.IP) error {
	var network string
	var proto int
	var echoType icmp.Type
	var replyType icmp.Type
	if ip.To4() != nil {
		network = "ip4:icmp"
		proto = 1
		echoType = ipv4.ICMPTypeEcho
		replyType = ipv4.ICMPTypeEchoReply
	} else {
		network = "ip6:ipv6-icmp"
		proto = 58
		echoType = ipv6.ICMPTypeEchoRequest
		replyType = ipv6.ICMPTypeEchoReply
	}

	conn, err := icmp.ListenPacket(network, "")
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline) // _ = error: deadline advisory — best-effort IO bound
	}

	// Use a random ID + seq per probe to prevent concurrent probes
	// to the same IP from stealing each other's echo replies.
	echoID := uint16(rand.Uint32())  //nolint:gosec // G404: ICMP echo ID — not cryptographic
	echoSeq := uint16(rand.Uint32()) //nolint:gosec // G404: ICMP echo seq — not cryptographic

	message := icmp.Message{
		Type: echoType,
		Code: 0,
		Body: &icmp.Echo{
			ID:   int(echoID),
			Seq:  int(echoSeq),
			Data: make([]byte, probeICMPDataSize),
		},
	}
	messageData, err := message.Marshal(nil)
	if err != nil {
		return err
	}

	if _, err := conn.WriteTo(messageData, &net.IPAddr{IP: ip}); err != nil {
		return err
	}

	bufPtr, ok := icmpBufPool.Get().(*[]byte)
	if !ok {
		return errors.New("icmpBufPool.Get returned unexpected type")
	}
	defer icmpBufPool.Put(bufPtr)
	buffer := *bufPtr
	for {
		// Check context cancellation on each iteration.
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		n, peer, err := conn.ReadFrom(buffer)
		if err != nil {
			return err
		}

		rm, err := icmp.ParseMessage(proto, buffer[:n])
		if err != nil {
			continue
		}

		if rm.Type != replyType {
			continue
		}

		// Verify the echo reply matches our request to prevent
		// concurrent probes from stealing each other's responses.
		if echo, ok := rm.Body.(*icmp.Echo); ok {
			if uint16(echo.ID) != echoID || uint16(echo.Seq) != echoSeq { //nolint:gosec // G115: ICMP ID — protocol-bounded uint16
				continue
			}
		}

		switch p := peer.(type) {
		case *net.IPAddr:
			if p.IP.Equal(ip) {
				return nil
			}
		case *net.UDPAddr:
			if p.IP.Equal(ip) {
				return nil
			}
		case *net.TCPAddr:
			if p.IP.Equal(ip) {
				return nil
			}
		default:
			// Fallback: extract IP from any net.Addr via SplitHostPort.
			if host, _, err := net.SplitHostPort(peer.String()); err == nil {
				if peerIP := net.ParseIP(host); peerIP != nil && peerIP.Equal(ip) {
					return nil
				}
			}
		}
	}
}

func probeHTTP(ctx context.Context, ip net.IP, port int, useTLS, useHTTP3 bool, httpPool *httpClientPool) error {
	scheme := "http"
	if useTLS {
		scheme = "https"
	}
	url := fmt.Sprintf("%s://%s/", scheme, net.JoinHostPort(ip.String(), strconv.Itoa(port)))
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, url, http.NoBody)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "")
	// NOTE: req.Host is intentionally NOT overridden — the URL already
	// carries the probe IP (bracketed for IPv6), and a bare IPv6 literal
	// Host header would be invalid.

	var client *http.Client
	if useHTTP3 {
		// A throwaway transport per probe: a pooled http3.Transport would
		// reuse its QUIC connection from the second probe on, timing warm
		// connections against the TLS probes' cold handshakes.
		var closeH3 func()
		client, closeH3 = newHTTP3ProbeClient()
		defer closeH3()
	} else {
		var err error
		client, err = httpPool.get(port, useTLS)
		if err != nil {
			return err
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	// Drain before Close: an unread body resets the HTTP/2/3 stream and
	// defeats the pooled client's connection reuse — every probe would pay
	// a fresh transport setup.  HEAD bodies are empty; the drain is
	// bounded anyway.
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	defer func() { _ = resp.Body.Close() }()
	return nil
}
