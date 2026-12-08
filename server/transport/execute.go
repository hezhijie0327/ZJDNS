// Protocol dispatch and execution: routing a query to its line (UDP/TCP/
// TLS/QUIC/HTTPS/HTTP3/ODOH/DTLS/TLCP/DNSCrypt, with SOCKS5 proxying) and
// the secure-transport query path.  The lines resolve through the registry
// (Stack.lines); the cross-line fallbacks (DNSCrypt→TCP, UDP→TCP on TC,
// DTLS→TLS, DTLCP→TLCP) are explicit policies here until they graduate to
// fallback Middleware (P3).

package transport

import (
	"context"
	"errors"
	"fmt"
	"time"
	"zjdns/config"
	"zjdns/internal/log"
	zpool "zjdns/internal/pool"

	"codeberg.org/miekg/dns"
)

// execute performs one DNS exchange attempt: deadline wrapping, line
// dispatch, and DNSCrypt/UDP→TCP fallback.  The 0x20 randomization and echo
// verification live in ExecuteQuery — the mismatch retry reuses this path
// with the original-case message — and Duration is accounted there so a
// retry measures the combined attempts.
func (s *Stack) execute(ctx context.Context, msg *dns.Msg, server *config.UpstreamServer) *Result {
	result := &Result{Server: server.Address, Protocol: server.Protocol}

	qname := ""
	if len(msg.Question) > 0 {
		qname = msg.Question[0].Header().Name
	}

	// Avoid a nested timeout timer when the caller already carries a tighter
	// deadline (recursive resolution wraps every NS query in a 9s deadline) —
	// a second WithTimeout duplicated the timer + context per query (a
	// dominant allocation under full guards).
	queryCtx := ctx
	var cancel context.CancelFunc
	if dl, ok := ctx.Deadline(); !ok || time.Until(dl) > s.timeout {
		queryCtx, cancel = context.WithTimeout(ctx, s.timeout)
	}
	if cancel != nil {
		defer cancel()
	}

	// Protocol is normalized to lowercase at registration (ConfigureServers);
	// the per-query ToLower scan is gone from the upstream hot path.
	protocol := server.Protocol

	if protocol == config.ProtoDNSCrypt || protocol == config.ProtoDNSCryptTCP {
		line := protocol
		q := &Query{Msg: msg, Server: server}
		resp, err := s.exchangeLine(ctx, line, q)
		result.Response, result.Error = resp.Msg, err

		// No Truncated check here: the dnscrypt line resolves TC
		// internally (padding escalation, then a TCP retry) — a truncated
		// response never escapes it.
		if line != config.ProtoDNSCryptTCP && result.Error != nil && !errors.Is(result.Error, context.Canceled) {
			// Same cancellation gate as the plain-UDP branch: a first-win
			// cancel is not a transport failure, and a doomed TCP attempt
			// on it only burns a slot.
			if log.IsDebug() {
				log.Debugf("UPSTREAM: DNSCrypt UDP query failed for %s, falling back to TCP: %v", qname, result.Error)
			}
			line = config.ProtoDNSCryptTCP
		}

		if line == config.ProtoDNSCryptTCP && protocol == config.ProtoDNSCrypt {
			// Use a fresh context for the TCP fallback — the UDP
			// attempt may have exhausted the original deadline.
			udpErr := result.Error
			tcpCtx, tcpCancel := context.WithTimeout(ctx, s.timeout)
			defer tcpCancel()
			if result.Response != nil {
				zpool.DefaultMessage.Put(result.Response)
				result.Response = nil
			}
			resp, err := s.exchangeLine(tcpCtx, line, q)
			result.Response, result.Error = resp.Msg, err
			if result.Error != nil && udpErr != nil {
				// Keep the UDP-side root cause for diagnostics — the plain
				// branch joins both.
				result.Error = errors.Join(udpErr, result.Error)
			}
			if result.Error == nil {
				if log.IsDebug() {
					log.Debugf("UPSTREAM: DNSCrypt TCP fallback succeeded for %s", qname)
				}
			} else if log.IsDebug() {
				log.Debugf("UPSTREAM: DNSCrypt TCP fallback failed for %s: %v", qname, result.Error)
			}
		} else if result.Error != nil {
			if log.IsDebug() {
				log.Debugf("UPSTREAM: DNSCrypt query failed for %s via %s: %v", qname, server.Address, result.Error)
			}
		}

		result.Protocol = line
		return result
	}

	if config.IsSecureProtocol(protocol) {
		result.Response, result.Error = s.executeSecureQuery(queryCtx, msg, server, protocol)
	} else {
		var resp *Response
		if protocol == config.ProtoTCP {
			resp, result.Error = s.exchangeLine(queryCtx, protocol, &Query{Msg: msg, Server: server})
			result.Response, result.Verified = resp.Msg, true
		} else {
			resp, result.Error = s.exchangeLine(queryCtx, config.ProtoUDP, &Query{Msg: msg, Server: server})
			result.Response, result.Verified = resp.Msg, resp.Verified
		}

		result.Protocol = server.Protocol

		if needsTCPFallback(result, protocol) {
			if result.Response != nil && result.Response.Truncated {
				if log.IsDebug() {
					log.Debugf("UPSTREAM: UDP response truncated for %s, falling back to TCP for %s", qname, server.Address)
				}
			} else {
				if log.IsDebug() {
					log.Debugf("UPSTREAM: UDP query failed for %s, falling back to TCP for %s: %v", qname, server.Address, result.Error)
				}
			}

			// Use a fresh context — the UDP attempt may have
			// exhausted the original deadline.  WithTimeout takes the
			// EARLIER of parent-deadline and timeout, so when the caller
			// set a budget the combined wait cannot exceed it; only
			// deadline-less parents get the full s.timeout here.
			tcpCtx, tcpCancel := context.WithTimeout(ctx, s.timeout)
			defer tcpCancel()

			tcpServer := *server
			tcpServer.Protocol = config.ProtoTCP

			tcpResp, tcpErr := s.exchangeLine(tcpCtx, config.ProtoTCP, &Query{Msg: msg, Server: &tcpServer})
			if tcpErr == nil {
				if result.Response != nil {
					zpool.DefaultMessage.Put(result.Response)
				}
				result.Response = tcpResp.Msg
				result.Error = nil
				result.Protocol = config.ProtoTCP
				// Stream transports are deterministic — a positively
				// verified result by definition.
				result.Verified = true
				if log.IsDebug() {
					log.Debugf("UPSTREAM: TCP fallback succeeded for %s via %s", qname, server.Address)
				}
			} else {
				if log.IsDebug() {
					log.Debugf("UPSTREAM: TCP fallback failed for %s via %s: %v", qname, server.Address, tcpErr)
				}
				// Discard the truncated UDP response — returning it as a
				// success would serve incomplete data without a TC signal.
				if result.Response != nil {
					zpool.DefaultMessage.Put(result.Response)
					result.Response = nil
				}
				if result.Error == nil {
					result.Error = fmt.Errorf("tcp fallback after truncated response failed: %w", tcpErr)
				} else {
					// Both transports failed — join the errors so neither
					// the original UDP failure nor the TCP failure is lost
					// for diagnostics.
					result.Error = errors.Join(result.Error, fmt.Errorf("tcp fallback failed: %w", tcpErr))
				}
			}
		}
	}

	return result
}

// exchangeLine routes one exchange through the named line, mapping the
// registry Transport's Response into the dispatcher's shapes.
func (s *Stack) exchangeLine(ctx context.Context, protocol string, q *Query) (*Response, error) {
	line, ok := s.lines[protocol]
	if !ok {
		return &Response{Protocol: protocol}, fmt.Errorf("unsupported protocol: %s", protocol)
	}
	return line.Exchange(ctx, q)
}

func (s *Stack) executeSecureQuery(ctx context.Context, msg *dns.Msg, server *config.UpstreamServer, protocol string) (*dns.Msg, error) {
	if server.SkipTLSVerify {
		if _, loaded := s.skipVerifyWarned.LoadOrStore(server.ServerName, struct{}{}); !loaded {
			log.Warnf("UPSTREAM: TLS verification disabled for %s — connection is vulnerable to MITM attacks", server.ServerName)
		}
	}

	if log.IsDebug() {
		log.Debugf("UPSTREAM: secure query to %s via %s", server.Address, protocol)
	}
	switch protocol {
	case config.ProtoDTLS:
		// RFC 8094 §3.3: fall back to TLS when DTLS fails (e.g. PMTU
		// drops large responses).  This works when DTLS and TLS share
		// the same port — the standard deployment is port 853 where
		// DTLS is UDP and TLS (DoT) is TCP.  The fallback dials TCP
		// to the same address; if the upstream has no TLS listener on
		// that port the fallback fails with "connection refused" (no
		// worse than no fallback at all).
		resp, err := s.exchangeLine(ctx, protocol, &Query{Msg: msg, Server: server})
		if err == nil {
			return resp.Msg, nil
		}
		if errors.Is(ctx.Err(), context.Canceled) {
			// Caller-side cancellation (first-win fan-out, shutdown): the
			// fallback would burn a full handshake nobody waits for.
			return nil, err
		}
		if log.IsDebug() {
			log.Debugf("UPSTREAM: DTLS query failed for %s, falling back to TLS: %v", server.Address, err)
		}
		// WithoutCancel+timeout, not ctx: the DTLS attempt consumed the
		// caller's deadline, and WithTimeout(ctx, ...) inherits the
		// already-expired parent deadline (min(parent, timeout) = past).
		// The cross-protocol fallback gets its own full budget while the
		// context values survive.
		tlsCtx, tlsCancel := context.WithTimeout(context.WithoutCancel(ctx), s.timeout)
		defer tlsCancel()
		tlsResp, tlsErr := s.exchangeLine(tlsCtx, config.ProtoTLS, &Query{Msg: msg, Server: server})
		if tlsErr != nil {
			// Both transports failed — keep the DTLS failure: it is the root
			// cause, and the fallback's own error ("connection refused" on a
			// port without a TLS listener) says nothing about it.
			return nil, errors.Join(err, fmt.Errorf("tls fallback failed: %w", tlsErr))
		}
		return tlsResp.Msg, nil
	case config.ProtoDTLCP:
		// Same RFC 8094 §3.3 pattern as DTLS→TLS: fall back to TLCP
		// when DTLCP fails.  Works when both share the same port.
		resp, err := s.exchangeLine(ctx, protocol, &Query{Msg: msg, Server: server})
		if err == nil {
			return resp.Msg, nil
		}
		if errors.Is(ctx.Err(), context.Canceled) {
			// Caller-side cancellation — the fallback would burn a full
			// handshake nobody waits for.
			return nil, err
		}
		if log.IsDebug() {
			log.Debugf("UPSTREAM: DTLCP query failed for %s, falling back to TLCP: %v", server.Address, err)
		}
		// WithoutCancel+timeout — same reason as DTLS→TLS: the DTLCP
		// attempt exhausted the caller's deadline, but values survive.
		tlcpCtx, tlcpCancel := context.WithTimeout(context.WithoutCancel(ctx), s.timeout)
		defer tlcpCancel()
		tlcpResp, tlcpErr := s.exchangeLine(tlcpCtx, config.ProtoTLCP, &Query{Msg: msg, Server: server})
		if tlcpErr != nil {
			// Both transports failed — keep the DTLCP failure (same reason
			// as the DTLS→TLS fallback).
			return nil, errors.Join(err, fmt.Errorf("tlcp fallback failed: %w", tlcpErr))
		}
		return tlcpResp.Msg, nil
	default:
		resp, err := s.exchangeLine(ctx, protocol, &Query{Msg: msg, Server: server})
		return resp.Msg, err
	}
}
