// Anonymized DNSCrypt relay target (https://dnscrypt.info — the Anonymized
// DNSCrypt protocol extension; reference: encrypted-dns-server
// anonymized_dns.rs).
//
// A client asking for anonymization prepends a relay header to an ordinary
// encrypted DNSCrypt query and sends it to a relay instead of the resolver:
//
//	<relay-query> ::= 0xff×8 0x00 0x00 <target-addr (16B, IPv4 as v4-mapped)>
//	                  <target-port (2B)> <encrypted DNSCrypt query>
//
// The relay validates the target (global unicast, port policy, blocklist,
// not itself), forwards the encapsulated query over its own per-query UDP
// socket, and returns the first upstream datagram that (a) originates from
// the target, (b) is not larger than the encapsulated query
// (anti-amplification: the relay never emits more bytes than it received),
// and (c) is either a DNSCrypt-encrypted response or a provider-certificate
// TXT response.  The relayed payload is opaque: queries and responses stay
// encrypted end-to-end, the relay only sees the target address.

package dnscrypt

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"zjdns/config"
	dnscryptcrypto "zjdns/internal/dnscryptcrypto"
	"zjdns/internal/log"
	"zjdns/internal/lrumap"
	"zjdns/internal/pool"

	"codeberg.org/miekg/dns"
)

// certCacheEntry is one cached provider-certificate response in the relayed
// certificate cache.
type certCacheEntry struct {
	wire   []byte
	expiry int64 // unix seconds (log.NowUnix clock)
}

// relaySelfAddrs is a snapshot of the host's interface addresses for the
// isSelf gate, valid until its refresh deadline.
type relaySelfAddrs struct {
	ips  []netip.Addr
	next int64 // unix seconds (log.NowUnix clock) of the next refresh
}

// relayConfig is the compiled Anonymized DNSCrypt relay policy.  A nil
// relayConfig on the Server disables the relay: relay-magic datagrams then
// fall through to the regular handshake path and are dropped there (the
// default — behavior is unchanged when the feature is off).
type relayConfig struct {
	allowNonReservedPorts bool
	allowedPorts          map[uint16]struct{}
	blacklist             []netip.Prefix
	ownPort               uint16
	certCache             *lrumap.Map[string, certCacheEntry]
	// ownAddrs snapshots the interface addresses isSelf matches against —
	// refreshed at most every DefaultDNSCryptRelaySelfAddrRefresh, never
	// per packet.
	ownAddrs atomic.Pointer[relaySelfAddrs]
	// sockets recycles the per-exchange forwarding sockets; nil (direct
	// struct literals in tests) falls back to create-per-exchange.
	sockets *relaySockets
	// isGlobal is the target-address gate.  Indirection exists so tests can
	// accept loopback targets — dev/CI hosts rarely hold a globally
	// routable address to bind a mock target on.
	isGlobal func(netip.Addr) bool
}

// relaySockets recycles the relay's forwarding sockets: under load each
// exchange would otherwise create and close one wildcard UDP socket — pure
// fd churn.  A checked-out socket is exclusive; release drains its pending
// datagrams so a late response from a previous exchange is never readable
// by the next borrower (the source-address filter would mask a
// different-target straggler, but a same-target late response is
// indistinguishable on the wire from a fresh one).  Idle sockets stay open
// up to the pool cap — bounded by DefaultDNSCryptRelaySocketPoolIdle; a nil
// pool (direct struct literals in tests) falls back to
// create-per-exchange.
type relaySockets struct {
	free chan *net.UDPConn
}

const (
	// relayOverhead is the relay header length after the magic: 16B
	// address + 2B port (ref ANONYMIZED_DNSCRYPT_OVERHEAD — the reference
	// strips the 10-byte magic at its call site, main.rs handle_client_query,
	// so its offsets are relative to the magic-stripped payload).
	relayOverhead = 16 + 2
	// relayHeaderSize is the full-packet relay header: the 10-byte query
	// magic + 16B address + 2B port (dnscrypt-proxy prepareForRelay wire
	// format: magic | ip.To16() | port | encrypted query).
	relayHeaderSize = len(relayQueryMagic) + relayOverhead
	// relayMinInnerQuerySize is the smallest accepted encapsulated query: a
	// DNSCrypt header floor (10B — smaller than any real encrypted query)
	// plus the DNS message header (ref: ANONYMIZED_DNSCRYPT_QUERY_MAGIC.len()
	// + DNS_HEADER_SIZE).
	relayMinInnerQuerySize = len(relayQueryMagic) + dns.MsgHeaderSize
	// relayNonReservedPortFloor is the first non-reserved TCP/UDP port.
	relayNonReservedPortFloor = 1024
	// relayCertQueryMinSize is the smallest relayed certificate query or
	// response: DNS header + provider-name prefix + qtype/qclass (ref:
	// DNS_HEADER_SIZE + prefix.len() + 4).
	relayCertQueryMinSize = dns.MsgHeaderSize + len(relayCertWirePrefix) + 4
	// relayCertWirePrefix is the wire-format qname prefix "2.dnscrypt-cert."
	// of a relayed certificate query/response: label "2" then label
	// "dnscrypt-cert" (ref: the ASCII prefix b"2.dnscrypt-cert." compared
	// against the presentation-format qname).
	relayCertWirePrefix = "\x01" + "2" + "\x0d" + "dnscrypt-cert"
)

// relayQueryMagic opens every anonymized relay query (ref
// ANONYMIZED_DNSCRYPT_QUERY_MAGIC) — dnscryptcrypto.AnonymizedMagic under
// its reference-implementation name; the upstream client builds packets
// with the same constant.
var relayQueryMagic = dnscryptcrypto.AnonymizedMagic

// quicV1Magic is the QUIC-colliding client-magic prefix the DNSCrypt spec
// §5.5 forbids; an encapsulated "query" carrying it is QUIC tunneling, not
// DNSCrypt (ref: "Protocol confusion with QUIC").
var quicV1Magic = [8]byte{0, 0, 0, 0, 0, 0, 0, 1}

// relayMinResponseSize is the smallest DNSCrypt-encrypted response: DNS
// header + the classical response framing (magic + nonce + tag + padding
// delimiter).  Computed once — the runtime check is a size+prefix test.
var relayMinResponseSize = dnscryptcrypto.MinResponseOverhead(dnscryptcrypto.XChacha20Poly1305) + dns.MsgHeaderSize

// relayForbiddenTargetPrefixes are the IANA special-use ranges §10.3 names
// explicitly ("documentation, benchmarking, and other special-use
// addresses").  They are enforced ALWAYS — including under the
// allow_private_targets opt-in — because they are unroutable as real
// destinations, unlike the RFC 1918 / ULA lab nets that opt-in re-admits.
var relayForbiddenTargetPrefixes = []netip.Prefix{
	// RFC 6761-registry and IANA special-purpose ranges the draft names
	// explicitly ("documentation, benchmarking, and other special-use
	// addresses"), completed with the remaining non-globally-routable
	// assignments.
	netip.MustParsePrefix("0.0.0.0/8"),       // this network (0.0.0.0 itself is caught by IsUnspecified)
	netip.MustParsePrefix("192.0.2.0/24"),    // documentation TEST-NET-1 (RFC 5737 §3.1)
	netip.MustParsePrefix("198.51.100.0/24"), // documentation TEST-NET-2 (RFC 5737 §3.2)
	netip.MustParsePrefix("203.0.113.0/24"),  // documentation TEST-NET-3 (RFC 5737 §3.3)
	netip.MustParsePrefix("2001:db8::/32"),   // documentation (RFC 3849 §2)
	netip.MustParsePrefix("198.18.0.0/15"),   // benchmarking (RFC 2544 Appendix C.2.2)
	netip.MustParsePrefix("2001:2::/48"),     // benchmarking (RFC 5180 §8)
	netip.MustParsePrefix("100.64.0.0/10"),   // shared address space / CGN (RFC 6598 §7)
	netip.MustParsePrefix("240.0.0.0/4"),     // reserved, formerly class E (RFC 1112 §4)
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF protocol assignments (RFC 6890 registry)
	netip.MustParsePrefix("192.88.99.0/24"),  // deprecated 6to4 relay anycast (RFC 7526)
	netip.MustParsePrefix("192.175.48.0/24"), // AS112 anycast service (RFC 7534)
	netip.MustParsePrefix("2002::/16"),       // 6to4, deprecated (RFC 7526)
}

// newRelayConfig compiles the certificate.dnscrypt.anonymized_dns settings
// into the runtime relay policy.  Returns nil when the relay is disabled.
func newRelayConfig(cfg *config.Anonymized, port string) (*relayConfig, error) {
	if cfg == nil {
		return nil, nil //nolint:nilnil // no relay block: valid configuration, not an error
	}
	ownPort, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return nil, fmt.Errorf("parsing dnscrypt port for anonymized_dns: %w", err)
	}
	r := &relayConfig{
		allowNonReservedPorts: cfg.AllowNonReservedPorts,
		allowedPorts:          make(map[uint16]struct{}, len(cfg.AllowedPorts)),
		ownPort:               uint16(ownPort), //nolint:gosec // G115: ParseUint(_, 10, 16) bounds the value
		certCache:             lrumap.New[string, certCacheEntry](config.DefaultDNSCryptRelayCertCacheSize),
		sockets:               newRelaySockets(config.DefaultDNSCryptRelaySocketPoolIdle),
		isGlobal:              isGlobalTarget,
	}
	if cfg.AllowPrivateTargets {
		// Lab opt-in (mirrors the oDoH relay's relay_allow_private): the
		// global-address gate drops everything but private ranges, so the
		// check becomes plain routability.  The §10.3 special-use table
		// still applies — those ranges are unroutable, not merely private.
		r.isGlobal = isRelayableTarget
	}
	for _, p := range cfg.AllowedPorts {
		r.allowedPorts[p] = struct{}{}
	}
	for _, raw := range cfg.BlacklistedIPs {
		pfx, err := parseRelayCIDR(raw)
		if err != nil {
			return nil, fmt.Errorf("parsing anonymized_dns blacklisted_ips entry %q: %w", raw, err)
		}
		r.blacklist = append(r.blacklist, pfx)
	}
	return r, nil
}

// startsRelayQuery reports whether b begins with the anonymized relay magic
// (ref starts_with_relay_magic).
func startsRelayQuery(b []byte) bool {
	return len(b) >= len(relayQueryMagic) && bytes.Equal(b[:len(relayQueryMagic)], relayQueryMagic[:])
}

// relayHandles reports whether the datagram or frame is an anonymized relay
// query and the relay is configured — the single gate the standalone read
// loop, the saturated inline path, and the shared-port demux path take
// before handing work to the relay core.
func (s *Server) relayHandles(b []byte) bool {
	return s.relay != nil && startsRelayQuery(b)
}

// handleAnonymizedDNS serves an anonymized relay query arriving over UDP:
// validate the target, forward the encapsulated encrypted query over a fresh
// UDP socket, and relay the first acceptable response back to the client
// (ref handle_anonymized_dns).  The caller gates on s.relay != nil.
func (s *Server) handleAnonymizedDNS(ctx context.Context, b []byte, clientAddr net.Addr, pc net.PacketConn) {
	s.relayExchange(ctx, b, clientAddr, func(response []byte, isCert bool) {
		if _, err := pc.WriteTo(response, clientAddr); err != nil {
			if log.IsDebug() {
				log.Debugf("DNSCRYPT: relay response write to %s failed: %v", clientAddr, err)
			}
		}
	})
}

// handleAnonymizedTCP serves an anonymized relay query arriving over a TCP
// connection (§10.3-1: relays MUST accept queries over TCP too — before this
// entry existed, anon-magic TCP frames fell into the decrypt path and tore
// the connection down).  The caller has already stripped the 2-byte TCP
// length prefix (§10.2); the response is written with a fresh length prefix.
// The caller gates on s.relay != nil.
func (s *Server) handleAnonymizedTCP(ctx context.Context, b []byte, conn net.Conn) {
	s.relayExchange(ctx, b, conn.RemoteAddr(), func(response []byte, isCert bool) {
		if err := conn.SetWriteDeadline(time.Now().Add(defaultWriteTimeout)); err != nil {
			if log.IsDebug() {
				log.Debugf("DNSCRYPT: relay TCP write deadline for %s failed: %v", conn.RemoteAddr(), err)
			}
			return
		}
		if err := dnscryptcrypto.WritePrefixed(response, conn); err != nil {
			if log.IsDebug() {
				log.Debugf("DNSCRYPT: relay TCP response write to %s failed: %v", conn.RemoteAddr(), err)
			}
		}
	})
}

// relayExchange is the transport-independent relay core shared by the UDP and
// TCP entries (§10.3-1: relays MUST accept queries over both TCP and UDP).
// It validates the relay header and target policy, forwards the encapsulated
// query to the target over UDP (§10.3-2: always UDP, even for a TCP client),
// and invokes sink exactly once with the first acceptable upstream response —
// or never, when the query is rejected or the target stays silent.  The
// response bytes are owned by relayExchange and valid only for the duration
// of the sink call (the UDP sink writes synchronously; the TCP sink frames
// with a fresh 2-byte length prefix, §10.2).
func (s *Server) relayExchange(ctx context.Context, b []byte, clientAddr net.Addr, sink func(response []byte, isCert bool)) {
	r := s.relay
	// Strip the 10-byte relay magic: the checks below mirror the reference
	// handler, whose caller hands it the magic-stripped payload
	// (ref "Short packet": the payload must exceed the IP+port header).
	if len(b) <= relayHeaderSize {
		if log.IsDebug() {
			log.Debugf("DNSCRYPT: relay query from %s too short", clientAddr)
		}
		return
	}
	payload := b[len(relayQueryMagic):]
	target := relayAddrFromBytes(payload[:16])
	if !r.isGlobal(target) {
		if log.IsDebug() {
			log.Debugf("DNSCRYPT: relay query from %s: target %s is not a global address", clientAddr, target)
		}
		return
	}
	if r.blacklisted(target) {
		if log.IsDebug() {
			log.Debugf("DNSCRYPT: relay query from %s: target %s blacklisted", clientAddr, target)
		}
		return
	}
	port := binary.BigEndian.Uint16(payload[16:relayOverhead])
	if !r.portAllowed(port) {
		if log.IsDebug() {
			log.Debugf("DNSCRYPT: relay query from %s: target port %d forbidden", clientAddr, port)
		}
		return
	}
	if r.isSelf(target, port) {
		if log.IsDebug() {
			log.Debugf("DNSCRYPT: relay query from %s: target %s:%d is this server (would relay to self)", clientAddr, target, port)
		}
		return
	}
	inner := payload[relayOverhead:]
	if len(inner) < relayMinInnerQuerySize || len(inner) > config.DefaultDNSCryptRelayMaxPacketSize {
		if log.IsDebug() {
			log.Debugf("DNSCRYPT: relay query from %s: unexpected encapsulated query length %d", clientAddr, len(inner))
		}
		return
	}
	if len(inner) > len(quicV1Magic) && bytes.Equal(inner[:len(quicV1Magic)], quicV1Magic[:]) {
		if log.IsDebug() {
			log.Debugf("DNSCRYPT: relay query from %s: QUIC protocol confusion", clientAddr)
		}
		return
	}
	if startsRelayQuery(inner) {
		if log.IsDebug() {
			log.Debugf("DNSCRYPT: relay query from %s: nested relay query (loop)", clientAddr)
		}
		return
	}

	// Certificate queries are the only cache-eligible class (§10.3): parse
	// the question once — the cache lookup, the response match, and the
	// cache store all read the same wire fields.
	queryQname, certQuery := relayCertQueryInfo(inner)
	if certQuery {
		// Certificate-response cache: an unexpired entry for the same
		// target + question is served directly, re-stamped with the current
		// tid and bounded by the same anti-amplification rule.  Deviation
		// from the reference (documented): encrypted-dns-server always
		// forwards and substitutes the cached certificate post-hoc —
		// identical from the client's point of view (the fresh answer is
		// discarded on a hit), but cache-first also skips the upstream
		// round trip and keeps serving a warm certificate while the target
		// is unreachable.
		if response := r.cachedCertResponse(target, port, inner, queryQname); response != nil {
			sink(response, false)
			return
		}
	}

	// Forwarding socket: recycled across exchanges by the pool (per-query
	// create/close is pure fd churn under relay load).  Responses are
	// accepted only from the exact target below (ref upstream_udp_socket +
	// response_addr filter).
	sock := r.sockets.acquire()
	if sock == nil {
		if log.IsDebug() {
			log.Debugf("DNSCRYPT: relay socket setup failed")
		}
		return
	}
	defer r.sockets.release(sock)

	upAddr := net.UDPAddrFromAddrPort(netip.AddrPortFrom(target, port))
	if _, err := sock.WriteToUDP(inner, upAddr); err != nil {
		if log.IsDebug() {
			log.Debugf("DNSCRYPT: relay forward to %s failed: %v", upAddr, err)
		}
		return
	}

	// Wait (bounded) for the first acceptable response datagram.  The
	// reference waits indefinitely; here the wait is capped by
	// DefaultDNSCryptRelayTimeout so a silent target cannot pin a handler
	// goroutine forever.
	buf := pool.DefaultBuffer.Get()
	defer pool.DefaultBuffer.Put(buf)
	deadline := time.Now().Add(config.DefaultDNSCryptRelayTimeout)
	responseLen := 0
	isCert := false
	for ctx.Err() == nil {
		if err := sock.SetReadDeadline(deadline); err != nil {
			if log.IsDebug() {
				log.Debugf("DNSCRYPT: relay SetReadDeadline failed: %v", err)
			}
			return
		}
		n, from, err := sock.ReadFromUDP(buf)
		if err != nil {
			if log.IsDebug() {
				log.Debugf("DNSCRYPT: relay read from %s failed: %v", upAddr, err)
			}
			return
		}
		if from == nil || !relayFromIsTarget(from, target, port) {
			continue
		}
		// Anti-amplification: the relay must never return more bytes to the
		// client than the client sent, so an upstream response larger than
		// the encapsulated query is dropped (this covers post-quantum
		// certificates too — a client wanting a large PQ certificate pads
		// its query to at least the response size).
		if n > len(inner) {
			continue
		}
		if isRelayEncryptedResponse(buf[:n]) {
			responseLen = n
			break
		}
		if certQuery && relayIsCertificateResponse(buf[:n], inner, queryQname) {
			responseLen, isCert = n, true
			break
		}
		// Unrecognized datagram — keep waiting until the deadline (the
		// reference loops until a legal response arrives).
	}
	if responseLen == 0 {
		if log.IsDebug() {
			log.Debugf("DNSCRYPT: relay target %s:%d produced no acceptable response", target, port)
		}
		return
	}

	response := buf[:responseLen]
	if isCert {
		response = r.cacheCertificateResponse(target, port, queryQname, response)
	}
	if log.IsDebug() {
		kind := "encrypted"
		if isCert {
			kind = "certificate"
		}
		log.Debugf("DNSCRYPT: relay forwarded %dB query, returned %dB %s response to %s", len(inner), responseLen, kind, clientAddr)
	}
	sink(response, isCert)
}

// cacheCertificateResponse stores a freshly received certificate response,
// keyed by target and question.  Only complete (non-truncated) answers
// populate the cache (ref: the None-if-truncated match arm).  qname comes
// from relayCertQueryInfo — the caller only reaches here for a matched
// certificate query.
func (r *relayConfig) cacheCertificateResponse(target netip.Addr, port uint16, qname, response []byte) []byte {
	if relayIsTruncated(response) {
		return response
	}
	r.certCache.Set(relayCertCacheKey(target, port, qname), certCacheEntry{
		wire:   bytes.Clone(response),
		expiry: log.NowUnix() + int64(config.DefaultDNSCryptRelayCertCacheTTL/time.Second), //nolint:gosec // G115: TTL is a small constant
	})
	return response
}

// cachedCertResponse returns the cached certificate for a certificate query,
// re-stamped with the current transaction ID and re-checked against the
// amplification bound; nil when nothing usable is cached (ref: the same
// constraints the reference applies to its post-hoc substitute).  qname is
// the query's wire question from relayCertQueryInfo.
func (r *relayConfig) cachedCertResponse(target netip.Addr, port uint16, query, qname []byte) []byte {
	entry, ok := r.certCache.Get(relayCertCacheKey(target, port, qname))
	if !ok || entry.expiry <= log.NowUnix() {
		return nil
	}
	cached := bytes.Clone(entry.wire)
	cached[0], cached[1] = query[0], query[1] // re-stamp the current tid
	if len(cached) > len(query) {
		return nil
	}
	return cached
}

// relayCertCacheKey identifies a relayed certificate by target and queried
// provider name (the reference hashes header+target+qname with SipHash; a
// plain string key is equivalent).
func relayCertCacheKey(target netip.Addr, port uint16, qname []byte) string {
	var b strings.Builder
	b.WriteString(target.String())
	b.WriteByte(':')
	b.WriteString(strconv.FormatUint(uint64(port), 10))
	b.WriteByte(':')
	b.Write(qname)
	return b.String()
}

// isRelayEncryptedResponse reports whether b is a DNSCrypt-encrypted
// response (resolver-magic prefix within the UDP size bounds, ref
// is_encrypted_response).
func isRelayEncryptedResponse(b []byte) bool {
	return len(b) >= relayMinResponseSize &&
		len(b) <= config.DefaultDNSCryptRelayMaxPacketSize &&
		bytes.Equal(b[:dnscryptcrypto.ResolverMagicSize], dnscryptcrypto.ResolverMagic[:])
}

// relayCertQueryInfo reports whether query is a provider certificate TXT
// query ("2.dnscrypt-cert.*" qname, TXT/IN, QR clear — the only relayed
// query class eligible for the certificate cache) and, when it is, its
// wire-format qname — parsed once per exchange, since the cache lookup, the
// response match, and the cache store all read the same question.
func relayCertQueryInfo(query []byte) (qname []byte, isCertQuery bool) {
	if len(query) < relayCertQueryMinSize || len(query) > config.DefaultDNSCryptRelayMaxPacketSize ||
		query[2]&0x80 != 0 {
		return nil, false
	}
	qtype, qclass, ok := relayQtypeQclass(query)
	if !ok || qtype != dns.TypeTXT || qclass != dns.ClassINET {
		return nil, false
	}
	qname, ok = relayQname(query)
	if !ok || len(qname) <= len(relayCertWirePrefix) ||
		string(qname[:len(relayCertWirePrefix)]) != relayCertWirePrefix {
		return nil, false
	}
	return qname, true
}

// relayIsCertificateResponse reports whether resp is the TXT certificate
// answer for the relayed certificate query: matching transaction ID, QR bit
// set, TXT/IN question, identical qname with the standard prefix (ref
// is_certificate_response).  queryQname is the query's wire question from
// relayCertQueryInfo — the caller only reaches here for a certificate query.
func relayIsCertificateResponse(resp, query, queryQname []byte) bool {
	if len(resp) < relayCertQueryMinSize || len(resp) > config.DefaultDNSCryptRelayMaxPacketSize ||
		binary.BigEndian.Uint16(resp[0:2]) != binary.BigEndian.Uint16(query[0:2]) ||
		resp[2]&0x80 == 0 {
		return false
	}
	respQtype, respQclass, ok := relayQtypeQclass(resp)
	if !ok || respQtype != dns.TypeTXT || respQclass != dns.ClassINET {
		return false
	}
	respQname, ok := relayQname(resp)
	return ok && bytes.Equal(respQname, queryQname)
}

// relayQname extracts the uncompressed wire-format question name from a
// one-question DNS message (ref dns::qname — compression indirections are
// rejected).
func relayQname(packet []byte) ([]byte, bool) {
	if len(packet) <= dns.MsgHeaderSize || binary.BigEndian.Uint16(packet[4:6]) != 1 {
		return nil, false
	}
	end, ok := relaySkipName(packet, dns.MsgHeaderSize)
	if !ok {
		return nil, false
	}
	return packet[dns.MsgHeaderSize:end], true
}

// relayQtypeQclass returns the question type/class of a one-question DNS
// message (ref dns::qtype_qclass).
func relayQtypeQclass(packet []byte) (qtype, qclass uint16, ok bool) {
	if len(packet) < dns.MsgHeaderSize || binary.BigEndian.Uint16(packet[4:6]) != 1 {
		return 0, 0, false
	}
	off, ok := relaySkipName(packet, dns.MsgHeaderSize)
	if !ok || len(packet)-off < 4 {
		return 0, 0, false
	}
	return binary.BigEndian.Uint16(packet[off:]), binary.BigEndian.Uint16(packet[off+2:]), true
}

// relaySkipName advances past the uncompressed question name starting at
// off; compression pointers are rejected.
func relaySkipName(packet []byte, off int) (int, bool) {
	for {
		if off >= len(packet) {
			return 0, false
		}
		l := int(packet[off])
		if l&0xc0 == 0xc0 {
			return 0, false
		}
		if l == 0 {
			return off + 1, true
		}
		off += 1 + l
	}
}

// relayIsTruncated reports whether the DNS message carries the TC flag (ref
// dns::is_truncated) — a truncated response never populates the cache.
func relayIsTruncated(packet []byte) bool {
	return len(packet) >= 4 && binary.BigEndian.Uint16(packet[2:4])&0x0200 != 0
}

// relayAddrFromBytes parses the 16-byte relay-header address, collapsing
// v4-mapped IPv6 to plain IPv4 (ref Ipv6Addr::to_ipv4).
func relayAddrFromBytes(b []byte) netip.Addr {
	var ip16 [16]byte
	copy(ip16[:], b)
	return netip.AddrFrom16(ip16).Unmap()
}

// isGlobalTarget is the default relay target gate (§10.3: "MUST reject
// targets that are not globally routable, including unspecified, loopback,
// link-local, multicast, private-use, unique-local, documentation,
// benchmarking, and other special-use addresses"): global unicast only —
// never loopback, private (RFC 1918 / IPv6 ULA), link-local unicast,
// unspecified, multicast, the IPv4 limited-broadcast address, or any
// relayForbiddenTargetPrefixes range.  (The previous narrow set without the
// special-use table was an intentional-but-unregistered deviation from the
// Rust registry-based check — see the HANDOVER relay design; this gate is
// now aligned with §10.3.)
func isGlobalTarget(ip netip.Addr) bool {
	// IsLoopback is explicit: netip's IsPrivate covers RFC 1918/ULA only,
	// so without this check the default gate would admit loopback.
	return !ip.IsLoopback() && isRelayableTarget(ip) && !ip.IsPrivate()
}

// isRelayableTarget is the allow_private_targets gate: the explicit opt-in
// admits loopback and RFC 1918 / ULA lab nets alike (mirroring the oDoH
// relay's relay_allow_private — loopback included), which is what makes
// single-box interop (dnscrypt-proxy → relay → local target) testable;
// but link-local, unspecified, multicast and the §10.3 special-use table
// stay rejected — unroutable by definition, not merely private.
func isRelayableTarget(ip netip.Addr) bool {
	return ip.IsValid() && (ip.IsLoopback() || ip.IsGlobalUnicast()) && !ip.IsLinkLocalUnicast() && !isSpecialUseTarget(ip)
}

// isSpecialUseTarget reports whether ip falls inside one of the §10.3
// special-use ranges (documentation, benchmarking, shared address space,
// reserved) — always rejected, regardless of the private-targets opt-in.
func isSpecialUseTarget(ip netip.Addr) bool {
	for _, pfx := range relayForbiddenTargetPrefixes {
		if pfx.Contains(ip) {
			return true
		}
	}
	return false
}

// relayFromIsTarget reports whether the datagram's source address equals the
// relay target exactly (ref response_addr != upstream_address filter).
func relayFromIsTarget(from *net.UDPAddr, target netip.Addr, port uint16) bool {
	fromAddr, ok := netip.AddrFromSlice(from.IP)
	return ok && fromAddr.Unmap() == target.Unmap() && from.Port == int(port)
}

// blacklisted reports whether ip falls inside any configured blacklisted
// prefix (ref anonymized_dns_blacklisted_ips).
func (r *relayConfig) blacklisted(ip netip.Addr) bool {
	for _, pfx := range r.blacklist {
		if pfx.Contains(ip) {
			return true
		}
	}
	return false
}

// portAllowed applies the target-port policy: any non-reserved port when
// allow_non_reserved_ports is set, else the explicit allowed_ports list
// (ref: the same two-term expression).  With neither configured, no target
// port qualifies — the relay then rejects everything at the port gate.
func (r *relayConfig) portAllowed(port uint16) bool {
	if _, ok := r.allowedPorts[port]; ok {
		return true
	}
	return r.allowNonReservedPorts && port >= relayNonReservedPortFloor
}

// isSelf reports whether the target is this machine's own DNSCrypt listener
// (ref "Would be relaying to self" — listen_addrs + external_addr; ZJDNS
// uses the simpler rule: target port == our DNSCrypt UDP port and the
// target IP is one of the host's interface addresses).  The interface scan
// is a syscall — it reads a snapshot refreshed at most every
// DefaultDNSCryptRelaySelfAddrRefresh, never per packet.  The snapshot is a
// deliberate bounded trade: an interface address added mid-window is
// missed for ≤ the refresh interval (self-relay is a single-hop loop, not
// an amplification loop), and a failed refresh leaves the previous
// snapshot standing.
func (r *relayConfig) isSelf(target netip.Addr, port uint16) bool {
	if port != r.ownPort {
		return false
	}
	now := log.NowUnix()
	snap := r.ownAddrs.Load()
	if snap == nil || now >= snap.next {
		addrs, err := net.InterfaceAddrs()
		if err != nil {
			return false
		}
		ips := make([]netip.Addr, 0, len(addrs))
		for _, a := range addrs {
			ipnet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			own, ok := netip.AddrFromSlice(ipnet.IP)
			if ok {
				ips = append(ips, own)
			}
		}
		fresh := &relaySelfAddrs{ips: ips, next: now + int64(config.DefaultDNSCryptRelaySelfAddrRefresh/time.Second)} //nolint:gosec // G115: the refresh interval is a small constant
		r.ownAddrs.Store(fresh)
		snap = fresh
	}
	for _, own := range snap.ips {
		if own.Unmap() == target.Unmap() {
			return true
		}
	}
	return false
}

func newRelaySockets(idle int) *relaySockets {
	return &relaySockets{free: make(chan *net.UDPConn, idle)}
}

// acquire returns an idle socket or dials a fresh one; nil when dialing
// failed.
func (p *relaySockets) acquire() *net.UDPConn {
	select {
	case c := <-p.free:
		return c
	default:
	}
	c, err := net.ListenUDP("udp", nil)
	if err != nil {
		return nil
	}
	return c
}

// release drains a returned socket's pending datagrams and parks it for
// reuse, closing it when the pool is full — or when the platform cannot
// prove the queue dry (a stale datagram must never be readable by the next
// borrower: a late same-target response is indistinguishable on the wire
// from a fresh one, and the client's nonce check would turn it into a
// wasted round trip).
func (p *relaySockets) release(c *net.UDPConn) {
	if p == nil {
		_ = c.Close()
		return
	}
	if !drainRelaySocket(c) {
		_ = c.Close()
		return
	}
	select {
	case p.free <- c:
	default:
		_ = c.Close()
	}
}

// closeAll closes every parked socket — the shutdown sweep (in-flight
// exchanges are gone by the time it runs; a straggler release after it
// re-parks or closes, both harmless on a stopped server).  A shutdown that
// times out (ctx.Done) skips the sweep: the ≤ pool-cap parked fds stay open
// until process exit — bounded, and reclaimed by the OS.
func (p *relaySockets) closeAll() {
	if p == nil {
		return
	}
	for {
		select {
		case c := <-p.free:
			_ = c.Close()
		default:
			return
		}
	}
}

// parseRelayCIDR accepts a CIDR prefix or a bare IP (a single-host prefix).
func parseRelayCIDR(raw string) (netip.Prefix, error) {
	if pfx, err := netip.ParsePrefix(raw); err == nil {
		return pfx.Masked(), nil
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("not an IP or CIDR prefix: %w", err)
	}
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}
