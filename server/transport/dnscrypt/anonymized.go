// Client side of Anonymized DNSCrypt (draft-denis-dprive-dnscrypt §10.2):
// the query travels to a relay prefixed with the target's IP and port, so
// the resolver sees the relay instead of this server.  The relay cannot
// decrypt the payload — the prefix is the only thing it reads.

package dnscrypt

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
	"strings"
	"zjdns/config"
	"zjdns/internal/hostresolve"
	"zjdns/internal/log"

	dnscryptcrypto "zjdns/internal/dnscryptcrypto"
	zstamp "zjdns/internal/stamp"
)

// anonRoute is a resolved relay hop: the dial address and the packet prefix
// that tells the relay where the payload is bound.
type anonRoute struct {
	// dialAddr is the relay as "host:port" — hostresolve.Default resolves the
	// host on dial, with its usual cache.
	dialAddr string
	// prefix is AnonymizedMagic + the 16-byte (IPv4-mapped) target IP + the
	// 2-byte big-endian target port (§10.2).
	prefix []byte
}

// anonymizedRoute resolves the upstream's relay setting against the target
// address.  Returns nil without a relay configured — the caller dials the
// target directly as before.
func anonymizedRoute(ctx context.Context, server *config.UpstreamServer, targetAddr string) (*anonRoute, error) {
	if server.Relay == "" {
		return nil, nil //nolint:nilnil // no relay configured: the direct route is the normal case
	}
	relayAddr := server.Relay
	if strings.HasPrefix(relayAddr, "sdns://") {
		stamp, err := zstamp.Parse(relayAddr)
		if err != nil {
			return nil, fmt.Errorf("parsing relay stamp: %w", err)
		}
		relayAddr = stamp.Address
	}

	// The prefix carries the target's IP: stamps normalize DNSCrypt
	// addresses to IP:port, a plain host:port resolves here (once per
	// lookup; hostresolve.Default caches).
	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		return nil, fmt.Errorf("splitting dnscrypt target %q: %w", targetAddr, err)
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || port == 0 {
		return nil, fmt.Errorf("dnscrypt target %q: invalid port", targetAddr)
	}
	var ip net.IP
	if parsed := net.ParseIP(host); parsed != nil {
		ip = parsed
	} else {
		ips, lookupErr := hostresolve.Default.LookupHost(ctx, host)
		if lookupErr != nil || len(ips) == 0 {
			return nil, fmt.Errorf("resolving dnscrypt target %q: %w", host, lookupErr)
		}
		ip = ips[0]
	}

	prefix := make([]byte, dnscryptcrypto.AnonymizedOverhead)
	copy(prefix, dnscryptcrypto.AnonymizedMagic[:])
	copy(prefix[len(dnscryptcrypto.AnonymizedMagic):], ip.To16())
	binary.BigEndian.PutUint16(prefix[len(prefix)-dnscryptcrypto.AnonymizedPortLen:], uint16(port)) //nolint:gosec // G115: ParseUint(_, 10, 16) bounds the value
	return &anonRoute{dialAddr: relayAddr, prefix: prefix}, nil
}

// anonymized wraps a query payload with the route's prefix — the UDP packet
// and the raw-pool TCP frame are exactly this byte string; the 2-byte TCP
// length prefix is added by the frame writers on top.
func (r *anonRoute) anonymized(payload []byte) []byte {
	if r == nil {
		return payload
	}
	packet := make([]byte, 0, len(r.prefix)+len(payload))
	packet = append(packet, r.prefix...)
	return append(packet, payload...)
}

// budgetPadding reduces the UDP padding budget by the prefix length: the
// budget bounds the whole datagram, and the relay counts the prefix against
// the anti-amplification response cap too.  The min-query-size floor
// (DefaultDNSCryptMinQueryLen) can push the datagram past the budget — the
// floor wins, the budget is not a hard cap here.
func (r *anonRoute) budgetPadding(budget int) int {
	if r == nil {
		return budget
	}
	adjusted := budget - len(r.prefix)
	if adjusted < config.DefaultDNSCryptMinQueryLen {
		return config.DefaultDNSCryptMinQueryLen
	}
	return adjusted
}

// debugfRelay logs one routing line per query attempt — cert fetches and
// TC retries included, the anonymized path is rare enough not to gate it.
func debugfRelay(route *anonRoute, server *config.UpstreamServer) {
	if route != nil && log.IsDebug() {
		log.Debugf("UPSTREAM: DNSCrypt %s via anonymized relay %s", server.Address, route.dialAddr)
	}
}
