// Anonymized DNSCrypt relay target (https://dnscrypt.info — the Anonymized
// DNSCrypt protocol extension; reference: encrypted-dns-server
// anonymized_dns.rs).
//
// A client asking for anonymization prepends a relay header to an ordinary
// encrypted DNSCrypt query and sends it to a relay instead of the resolver:

// The anonymized relay forwarding-socket free list: bounded recycle of the
// per-exchange UDP sockets (release drains the kernel queue via one
// non-blocking Recvfrom pass — a stale datagram must not ride into the
// next borrow).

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
	"net"
)

func newRelaySockets(idle int) *relaySockets {
	return &relaySockets{free: make(chan *net.UDPConn, idle)}
}

// acquire returns an idle socket or dials a fresh one; nil when dialing
// failed.  A nil pool (struct literals in tests) falls back to
// create-per-exchange, mirroring release's nil guard.
func (p *relaySockets) acquire() *net.UDPConn {
	if p == nil {
		c, err := net.ListenUDP("udp", nil)
		if err != nil {
			return nil
		}
		return c
	}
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
