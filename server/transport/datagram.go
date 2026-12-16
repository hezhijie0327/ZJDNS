// The datagram-line capability seam: the pooled collect surface the
// spoof/hop defenses drive.  The defense state machines live in
// transport/middleware; a datagram line exposes its pooled sockets
// through DatagramCollect (type-asserted at composition), and a line
// without the capability runs no collect discipline.  (splitguard's
// segmented-write contract has no such seam: the pool conn is concrete,
// so the framer knob — pool.Conn.SetSegmentation — stays a direct call
// on the TCP write path.)

package transport

import (
	"context"
	"zjdns/config"
	"zjdns/internal/ipttl"
	"zjdns/server/defense"
	connpool "zjdns/server/transport/pool"

	"codeberg.org/miekg/dns"
)

// CollectSocket is one pooled datagram socket mid-exchange: ID tracking,
// the collect window registration, query retransmit, and the TTL capture
// the hop gate reads.  *pool.UDPConn implements it.
type CollectSocket interface {
	NextID() uint16
	ExchangeCollect(ctx context.Context, payload []byte, matchKey connpool.MatchKey) (<-chan connpool.CollectPacket, error)
	ReleaseCollect(matchKey connpool.MatchKey)
	WriteQuery(payload []byte) error
	// Capture is the socket's TTL/HopLimit capture (nil = unsupported —
	// the defined degradation: proxy relays, non-unix platforms).
	Capture() *ipttl.Capture
	IsDead() bool
}

// DatagramCollect is the pooled-datagram capability the spoof/hop collect
// machine drives: the per-upstream socket checkout (the pool key carries
// proxy + TTL-capture want), the shared TTL-fingerprint gate, and
// dead-socket eviction.  The plain line implements it; the middleware
// type-asserts the capability from the line it wraps.
type DatagramCollect interface {
	Transport
	// AcquireCollect checks out the pooled socket for server (TTL capture
	// requested per its hopguard defense flag).
	AcquireCollect(ctx context.Context, server *config.UpstreamServer) (CollectSocket, error)
	// EvictDead removes a socket the machine observed dead.
	EvictDead(cs CollectSocket)
	// HopGuard is the shared TTL-fingerprint gate (nil = hopguard off).
	HopGuard() *defense.HopGuard
	// WarnCaptureUnavailable notices the capture-unavailable degradation
	// once per address.
	WarnCaptureUnavailable(addr string)
}

// MatchQuestion reports whether the response echoes the query's question
// (RFC 7766 §7 discipline) — a stale or forged datagram must never be
// served on its ID alone.  Shared by every UDP/TCP read path (the plain
// line's single-read paths and the collect machine in the middleware).
func MatchQuestion(response, query *dns.Msg) bool {
	if len(response.Question) != 1 || len(query.Question) != 1 {
		return false
	}
	rq := response.Question[0]
	qq := query.Question[0]
	return dns.EqualName(rq.Header().Name, qq.Header().Name) &&
		dns.RRToType(rq) == dns.RRToType(qq) &&
		rq.Header().Class == qq.Header().Class
}
