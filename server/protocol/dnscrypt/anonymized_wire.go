// Anonymized DNSCrypt relay target (https://dnscrypt.info — the Anonymized
// DNSCrypt protocol extension; reference: encrypted-dns-server
// anonymized_dns.rs).
//
// A client asking for anonymization prepends a relay header to an ordinary
// encrypted DNSCrypt query and sends it to a relay instead of the resolver:

// The relay wire-level helpers shared by the UDP and TCP entry paths:
// certificate-response caching (the one cache the relay keeps), the query
// and response shape checks, the target self-address gate, and the
// forwarding-socket free list.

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
	"encoding/binary"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"zjdns/config"
	dnscryptcrypto "zjdns/internal/dnscryptcrypto"
	"zjdns/internal/log"

	"codeberg.org/miekg/dns"
)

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

// relayFromIsTarget reports whether the datagram's source address equals the
// relay target exactly (ref response_addr != upstream_address filter).
func relayFromIsTarget(from *net.UDPAddr, target netip.Addr, port uint16) bool {
	fromAddr, ok := netip.AddrFromSlice(from.IP)
	return ok && fromAddr.Unmap() == target.Unmap() && from.Port == int(port)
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
		// A failed refresh leaves the previous snapshot standing — the
		// documented trade; failing open here would admit self-relay while
		// a perfectly usable snapshot is in hand.  With no snapshot at all
		// the classification is impossible and the gate stays open.
		if addrs, err := interfaceAddrs(); err == nil {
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
	}
	if snap == nil {
		return false
	}
	for _, own := range snap.ips {
		if own.Unmap() == target.Unmap() {
			return true
		}
	}
	return false
}
