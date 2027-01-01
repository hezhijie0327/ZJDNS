// Package handler provides the DNS query processing pipeline: a composable
// middleware chain that validates, evaluates zone rules, parses EDNS, checks
// the cache, resolves via upstream/recursive, filters, and finalises responses.
package handler

import (
	"context"
	"encoding/binary"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"zjdns/config"
	"zjdns/edns"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/log"
	"zjdns/internal/pool"
	"zjdns/server/resolver"

	"codeberg.org/miekg/dns"
)

// Question is a type alias for resolver.Question.
type Question = resolver.Question

// Resolver is the interface for DNS query resolution.
type Resolver interface {
	Query(ctx context.Context, question Question, ecs *edns.ECSOption) *resolver.QueryResult
	UpstreamServers() []*config.UpstreamServer
	// IsTrustedRootKeyTag reports whether the key tag belongs to an active
	// root KSK the resolver currently trusts — the RFC 8509 §2.2 sentinel
	// check (root-key-sentinel-is/not-ta-<tag> labels).
	IsTrustedRootKeyTag(tag uint16) bool
}

// LatencyProber is the interface for latency-probing cache entries.
type LatencyProber interface {
	Start(qname string, qtype uint16, answer, authority, additional []dns.RR, validated bool, ecs *edns.ECSOption)
	Close()
}

// Handler processes DNS queries by delegating to the assembled middleware
// chain.  It is a thin adapter between protocol listeners and the chain —
// deliberately free of any other collaborator: the wiring (Server) owns the
// shared dependencies so background tasks read them from there, not through
// Handler accessors.
type Handler struct {
	closed atomic.Int32 // hot-path: checked on every query via atomic load

	chain QueryHandler
	ctx   context.Context
}

// qctxPool reuses QueryContext structs — one is allocated per query.  The
// full-field literal in ServeDNS overwrites every pooled field, so stale
// values can never leak into a new query.  Safe to reuse on return: all
// middleware chain execution is synchronous, and refresh goroutines capture
// only values (qname/qtype/ecs), never the QueryContext itself.
var qctxPool = sync.Pool{New: func() any { return new(QueryContext) }}

// NewHandler creates a Handler that dispatches queries to the assembled
// middleware chain under the given (server lifecycle) context.
func NewHandler(chain QueryHandler, ctx context.Context) *Handler {
	return &Handler{chain: chain, ctx: ctx}
}

// ── Lifecycle ────────────────────────────────────────────────────────────

// IsClosed reports whether the handler has been shut down.
func (h *Handler) IsClosed() bool { return h.closed.Load() != 0 }

// MarkClosed signals the handler to stop accepting new work.
func (h *Handler) MarkClosed() { h.closed.Store(1) }

// ── Query entry point ────────────────────────────────────────────────────

// ServeDNS handles an incoming DNS query from any protocol listener.
// It creates a QueryContext and delegates to the middleware chain.
func (h *Handler) ServeDNS(req *dns.Msg, meta *edns.RequestMeta) *dns.Msg {
	if meta == nil {
		meta = &edns.RequestMeta{}
	}

	if h.closed.Load() != 0 {
		msg := BuildResponseMsg(req)
		msg.Rcode = dns.RcodeServerFailure
		return msg
	}

	if req == nil || len(req.Question) == 0 {
		// BuildResponseMsg covers all three shapes (question / question-less /
		// nil) and sets RA — the previous hand-rolled form dropped it.
		msg := BuildResponseMsg(req)
		msg.Rcode = dns.RcodeFormatError
		return msg
	}

	// RFC 1035 §4.1.1: a message with the QR (response) bit set is not a
	// query — silently drop it.  Replying would answer to a spoofed source
	// (reflection) and miekg's UDP listener already skips these; the
	// hand-rolled TCP-family listeners funneled them into the chain.
	if req.Response {
		return nil
	}

	// The chain operates on the fully parsed message (Pseudo options, EDNS
	// version, flags).  No listener ever requests a question-only unpack
	// (none sets MsgOptionUnpackQuestion): a request whose listener parse
	// populated Pseudo is left untouched, and so is a wire whose additional
	// section is one RDLEN-0 OPT (EnsureFullUnpack's bare-OPT fast path —
	// nothing left to fold); a wire carrying no additional records (ARCOUNT=0)
	// has
	// nothing the chain could be missing and is left untouched too — the
	// second full parse it used to pay per no-EDNS query is gone.
	if err := EnsureFullUnpack(req); err != nil {
		if log.IsDebug() {
			log.Debugf("QUERY: full unpack failed: %v", err)
		}
		msg := BuildResponseMsg(req)
		msg.Rcode = dns.RcodeFormatError
		return msg
	}

	if log.IsDebug() {
		qname := req.Question[0].Header().Name
		qtype := dns.RRToType(req.Question[0])
		if meta.ClientName != "" {
			log.Debugf("QUERY: client IP=%s name=%s query=%s type=%s", meta.ClientIP, meta.ClientName, qname, dns.TypeToString[qtype])
		} else {
			log.Debugf("QUERY: client IP=%s query=%s type=%s", meta.ClientIP, qname, dns.TypeToString[qtype])
		}
	}

	qd := req.Question[0]
	qctx := qctxPool.Get().(*QueryContext)
	// Full-field literal: zeroes every pooled field not listed here.
	// Qname is an already-FQDN unpacked name, so strings.ToLower is exactly
	// dnsutil.Canonical minus the always-allocating strings.Map.
	*qctx = QueryContext{
		Req:        req,
		ClientIP:   meta.ClientIP,
		ClientName: meta.ClientName,
		IsSecure:   meta.IsSecure,
		Protocol:   meta.Protocol,
		StartTime:  time.Now(),
		Qname:      strings.ToLower(qd.Header().Name),
		Qtype:      dns.RRToType(qd),
		Qclass:     qd.Header().Class,
	}
	defer qctxPool.Put(qctx)

	queryCtx := h.ctx
	if meta.Ctx != nil {
		queryCtx = meta.Ctx
	}
	err := h.chain.ServeDNS(queryCtx, qctx)

	if err != nil && qctx.Res == nil {
		// The chain broke before building a response (the Stats middleware
		// already journalled the error outcome from qctx.Result/err).
		msg := BuildResponseMsg(req)
		msg.Rcode = dns.RcodeServerFailure
		return msg
	}

	if qctx.Res != nil && log.IsDebug() {
		qname := qctx.Qname
		qtype := qctx.Qtype
		// The message dump travels %q-escaped on the same line (the sanitizer
		// flattens newlines — a multi-line layout is never preserved).
		log.Debugf("RESULT: %s %s | rcode=%s, time=%v, answer=%d, authority=%d, additional=%d, ad=%t, msg=%q",
			qname, dns.TypeToString[qtype], dns.RcodeToString[qctx.Res.Rcode],
			time.Since(qctx.StartTime).Truncate(time.Microsecond), len(qctx.Res.Answer), len(qctx.Res.Ns),
			len(qctx.Res.Extra), qctx.Res.AuthenticatedData,
			qctx.Res.String())
	}

	return qctx.Res
}

// EnsureFullUnpack force-parses a request from its wire so the chain sees
// the EDNS options (Pseudo), version and flags.  It is the pipeline-entry
// parse step: ServeDNS calls it before dispatching to the chain, and
// protocol-level tests that feed packed wires to a middleware chain
// directly must call it too (mirroring the production entry contract).
// A request built from fields (Data == nil — direct ServeDNS calls,
// benchmarks) has no wire to unpack and is left untouched; a message whose
// Pseudo is already populated was fully unpacked by its listener.  A
// wire-bearing request with an empty Pseudo is re-parsed only when its
// ARCOUNT is non-zero AND the additional section carries state a bare walk
// could miss — an exactly-one-RDLEN-0-OPT section (a stub's default EDNS
// line) folds entirely into UDPSize/Security/Version at the listener's
// parse, Pseudo stays empty by construction (no options), and the re-parse
// re-derived nothing but cost half the per-query allocation profile.
func EnsureFullUnpack(req *dns.Msg) error {
	if len(req.Pseudo) == 0 && req.Data != nil && wireHasAdditional(req.Data) && !bareAdditionalOPT(req.Data) {
		req.Options = 0
		return req.Unpack()
	}
	return nil
}

// bareAdditionalOPT reports whether the wire's additional section is
// exactly one OPT RR with no options (RDLEN 0).  The fork's full unpack
// folds such an OPT into the folded fields and leaves Pseudo empty, so the
// ARCOUNT gate has nothing left to re-derive.
func bareAdditionalOPT(data []byte) bool {
	off := dns.MsgPrefixSize + dns.MsgHeaderSize // ARCOUNT offset end
	if len(data) < off+2 || binary.BigEndian.Uint16(data[off-2:]) != 1 {
		return false
	}
	wire := data[dns.MsgPrefixSize:]
	pos := dns.MsgHeaderSize
	qd := int(binary.BigEndian.Uint16(wire[4:6]))
	for range qd {
		p, ok := zdnsutil.SkipWireName(wire, pos)
		if !ok || p+4 > len(wire) {
			return false
		}
		pos = p + 4 // QTYPE(2) + QCLASS(2)
	}
	an := int(binary.BigEndian.Uint16(wire[6:8]))
	ns := int(binary.BigEndian.Uint16(wire[8:10]))
	if an != 0 || ns != 0 {
		return false // additional carries more than the bare OPT
	}
	p, ok := zdnsutil.SkipWireName(wire, pos)
	if !ok || p+10 != len(wire) || binary.BigEndian.Uint16(wire[p:]) != dns.TypeOPT {
		return false
	}
	return binary.BigEndian.Uint16(wire[p+8:]) == 0 // RDLEN 0
}

// wireHasAdditional reports whether the wire header advertises any
// additional records (ARCOUNT > 0) — the only section whose records can be
// missed by a partial unpack that the chain needs (an OPT carries EDNS
// state).  A listener that already fully parsed the message leaves Data set
// with zero ARCOUNT for an ordinary query; re-unpacking it doubled the
// unpack work that dominated the allocation profile (msg.unpackQuestions /
// newRR were the top sites).  Data starts with the 2-byte length prefix
// (dns.MsgPrefixSize), so ARCOUNT sits at prefix + 10.
func wireHasAdditional(data []byte) bool {
	off := dns.MsgPrefixSize + 10
	return len(data) >= off+2 && binary.BigEndian.Uint16(data[off:]) > 0
}

// Elapsed returns the time elapsed since start — the time.Now() timestamp
// captured when the QueryContext was built.  Monotonic, so never negative:
// a millisecond-scale query reads as milliseconds, where log.NowUnix (a
// once-per-second anchor) would read 0 or 1000 for every fast query.  A
// cache hit answered inside one clock tick still reads 0 where the monotonic
// clock is coarse (Windows) — quantisation, not a broken clock.
func Elapsed(start time.Time) time.Duration {
	return time.Since(start)
}

// BuildQueryMsg constructs a DNS query message for upstream/recursive resolution.
func BuildQueryMsg(ednsH *edns.Handler, question Question, ecs *edns.ECSOption, recursionDesired, isSecureConnection bool) *dns.Msg {
	msg := pool.DefaultMessage.Get()

	// RFC 5452 §4.2: the query ID must be unpredictable over the full
	// 0-65535 range — dns.ID() draws it from crypto/rand.  Set explicitly
	// so the ID does not depend on the question-setter's internals.
	msg.ID = dns.ID()
	zdnsutil.SetQuestionAny(msg, question.Name, question.Qtype, question.Qclass)
	msg.RecursionDesired = recursionDesired
	// RFC 4035 §3.2.2: propagate the client's CD bit by default; paths that
	// run local cryptographic validation (forward with trust anchors, or
	// recursive) set CD=1 per RFC 6840 §5.9 so upstreams return full DNSSEC
	// proofs without prematurely hiding bogus responses.
	msg.CheckingDisabled = question.CD

	if ednsH != nil {
		ednsH.ApplyToMessage(msg, edns.MessageOptions{
			ECS:                ecs,
			IsSecure:           isSecureConnection,
			IsRequest:          true,
			ClientWantsPadding: true,
		})
	}

	return msg
}
