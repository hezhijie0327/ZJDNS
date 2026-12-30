package tls

import (
	"net"
	"time"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/lrumap"

	"github.com/quic-go/quic-go"
)

// addrCacheTTL bounds how long a verified source address skips the QUIC
// Retry (RFC 9000 §8.1.1: an address validated once needs no re-validation
// within a short window).
const addrCacheTTL = 5 * time.Minute

// makeAddrValidator returns a quic-go VerifySourceAddress callback backed by
// an LRU cache of addresses that have demonstrably completed a handshake
// (marked via markAddrVerified — never on first sight, or a spoofed Initial
// would validate its own spoofed source address).
//
// quic-go's contract is the OPPOSITE of what the name suggests: returning
// true makes the server send a Retry (RFC 9000 §8.1 source-address
// validation), returning false proceeds with the handshake. A verified
// address therefore returns false; anything else returns true.
func makeAddrValidator(cache *lrumap.Map[string, time.Time]) func(net.Addr) bool {
	return func(addr net.Addr) bool {
		if cache == nil {
			return true
		}
		udpAddr, ok := addr.(*net.UDPAddr)
		if !ok {
			return true
		}
		if seenAt, exists := cache.Get(udpAddr.IP.String()); exists && time.Since(seenAt) < addrCacheTTL {
			return false // proven address — skip the Retry
		}
		return true // unknown or expired — prove address ownership first
	}
}

// markAddrVerified whitelists an address whose ownership has been proven by
// a completed handshake.  Call it AFTER the handshake — see
// markWhenHandshakeComplete.
func markAddrVerified(cache *lrumap.Map[string, time.Time], ip net.IP) {
	if cache == nil || ip == nil {
		return
	}
	cache.Set(ip.String(), time.Now())
}

// markWhenHandshakeComplete waits for the connection's handshake and only
// then whitelists its source address.  EarlyListener.Accept hands over 0-RTT
// connections BEFORE the handshake completes — the accept-time mark this
// replaces let a never-completing replay (e.g. a stolen 0-RTT ticket against
// a mutual-TLS listener) launder its address into the Retry whitelist
// without proving ownership (RFC 9000 §8.1.1).  The connection's own context
// cancels the wait when the handshake fails.
func markWhenHandshakeComplete(conn *quic.Conn, cache *lrumap.Map[string, time.Time]) {
	defer zdnsutil.HandlePanic("Retry whitelist marker")
	if cache == nil || conn == nil {
		return
	}
	select {
	case <-conn.HandshakeComplete():
		if udpAddr, ok := conn.RemoteAddr().(*net.UDPAddr); ok {
			markAddrVerified(cache, udpAddr.IP)
		}
	case <-conn.Context().Done():
	}
}
