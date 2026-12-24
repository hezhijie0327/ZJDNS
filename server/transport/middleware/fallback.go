// Cross-line fallback as a Middleware: the primary line's failure (or, for
// the datagram line, a truncated response) retries the query once over a
// sibling line, with the per-policy budget and error-join semantics.

package middleware

import (
	"context"
	"errors"
	"fmt"
	"time"
	"zjdns/internal/log"
	"zjdns/server/transport"

	msgpool "zjdns/internal/pool"
)

// fallbackTransport is the composed cross-line retry around a primary line.
type fallbackTransport struct {
	next transport.Transport
	fb   transport.Transport
	spec FallbackSpec
}

// fallbackSpecs pins the four cross-line policies: sibling line, trigger,
// budget and labelling — the exact semantics of the legacy dispatcher
// branches, composed instead of hardcoded.
type FallbackSpec struct {
	// To names the fallback line (config.Proto*).
	To string
	// When fires the fallback on the primary's outcome.  Implementations
	// gate on resp.Error (and resp.Msg.Truncated for the datagram line);
	// caller-side cancellation must never fire it.
	When func(resp *transport.Response) bool
	// FreshCtx gives the fallback its own full budget on a context.WithoutCancel
	// parent — for lines whose primary attempt consumed the caller's
	// deadline (DTLS/DTLCP).  Without it the fallback inherits the parent
	// deadline (fresh-context semantics of the UDP/DNSCrypt branches).
	FreshCtx bool
	// RewriteProto labels a successful fallback answer with the fallback
	// line (UDP→TCP and DNSCrypt→TCP do; DTLS→TLS keeps the primary label).
	RewriteProto bool
	// Label wraps the fallback error ("tcp fallback failed: …"); empty
	// keeps the raw fallback error (the DNSCrypt branch).
	Label string
	// LabelNoRoot wraps the fallback error when the primary produced no
	// error of its own (the UDP truncation case: "tcp fallback after
	// truncated response failed").
	LabelNoRoot string
	// KeepsToOnFailure labels a FAILED fallback with the fallback line
	// (the DNSCrypt branch sets Protocol=dnscrypt-tcp either way; the
	// UDP branch keeps udp).
	KeepsToOnFailure bool
	// Timeout is the fallback own budget (the Stack per-exchange timeout).
	Timeout time.Duration
}

// Unwrap exposes the primary line for capability walks (transport.WarmerFor).
func (t *fallbackTransport) Unwrap() transport.Transport { return t.next }

// Fallback composes the cross-line retry around the primary line.
func Fallback(spec *FallbackSpec, fallbackLine transport.Transport) transport.Middleware {
	return func(next transport.Transport) transport.Transport {
		return &fallbackTransport{next: next, fb: fallbackLine, spec: *spec}
	}
}

// FallbackWhenError fires the fallback on any transport failure except a
// caller-side cancellation (resolver first-wins fan-out, shutdown) — a
// canceled primary is not a transport failure, and a doomed fallback on it
// only burns a slot.
func FallbackWhenError(resp *transport.Response) bool {
	return resp.Error != nil && !errors.Is(resp.Error, context.Canceled)
}

// FallbackWhenErrorOrTruncated adds the datagram truncation case: a TC bit
// means the UDP answer is incomplete — the TCP fallback must fetch the
// full response.
func FallbackWhenErrorOrTruncated(resp *transport.Response) bool {
	return FallbackWhenError(resp) || (resp.Error == nil && resp.Msg != nil && resp.Msg.Truncated)
}

// Exchange runs the primary; on the spec's condition it retries once over
// the fallback line with a fresh context (the primary attempt may have
// exhausted the caller's deadline) and joins both errors so neither the
// original failure nor the fallback failure is lost for diagnostics.
func (t *fallbackTransport) Exchange(ctx context.Context, q *transport.Query) (*transport.Response, error) {
	resp, err := t.next.Exchange(ctx, q)

	parent := resp
	if parent == nil {
		parent = &transport.Response{Protocol: q.Server.Protocol}
	}
	if parent.Error == nil {
		parent.Error = err
	}

	if !t.spec.When(parent) {
		return resp, err
	}

	qname := ""
	if len(q.Msg.Question) > 0 {
		qname = q.Msg.Question[0].Header().Name
	}
	if parent.Error != nil {
		if log.IsDebug() {
			log.Debugf("UPSTREAM: %s query failed for %s, falling back to %s: %v", parent.Protocol, qname, t.spec.To, parent.Error)
		}
	} else if log.IsDebug() {
		log.Debugf("UPSTREAM: %s response truncated for %s, falling back to %s", parent.Protocol, qname, t.spec.To)
	}

	var execCtx context.Context
	var cancel context.CancelFunc
	if t.spec.FreshCtx {
		// Detach from the caller's DEADLINE only: the primary attempt may
		// have consumed it (a blackholed upstream waits out the whole
		// budget), and WithTimeout(ctx, ...) would inherit the already-
		// expired parent deadline.  Caller CANCELLATION (a first-win
		// fan-out peer, shutdown) must still stop the fallback — the
		// context values survive via WithoutCancel and Canceled propagates
		// explicitly through the AfterFunc bridge.
		base, baseCancel := context.WithCancel(context.WithoutCancel(ctx))
		stop := context.AfterFunc(ctx, func() {
			if errors.Is(ctx.Err(), context.Canceled) {
				baseCancel()
			}
		})
		var timeoutCancel context.CancelFunc
		execCtx, timeoutCancel = context.WithTimeout(base, t.spec.Timeout)
		cancel = func() {
			stop()
			timeoutCancel()
			baseCancel()
		}
	} else {
		// A fresh deadline bounded by the caller's: WithTimeout takes the
		// EARLIER of parent-deadline and timeout, so a caller-set budget
		// bounds the combined wait; only deadline-less parents get the full
		// timeout (the UDP/DNSCrypt branch semantics).
		execCtx, cancel = context.WithTimeout(ctx, t.spec.Timeout)
	}
	defer cancel()

	// Discard the primary response — returning it as a success would serve
	// incomplete data without a TC signal (the datagram case).
	if parent.Msg != nil {
		msgpool.DefaultMessage.Put(parent.Msg)
	}

	fbServer := *q.Server
	fbServer.Protocol = t.spec.To
	fbResp, fbErr := t.fb.Exchange(execCtx, &transport.Query{Msg: q.Msg, Server: &fbServer})
	if fbErr != nil {
		if log.IsDebug() {
			log.Debugf("UPSTREAM: %s fallback failed for %s via %s: %v", parent.Protocol, qname, t.spec.To, fbErr)
		}
		root := parent.Error
		fbErrWrapped := fbErr
		label := t.spec.Label
		if root == nil && t.spec.LabelNoRoot != "" {
			label = t.spec.LabelNoRoot
		}
		if label != "" {
			fbErrWrapped = fmt.Errorf("%s: %w", label, fbErr)
		}
		proto := parent.Protocol
		if t.spec.KeepsToOnFailure {
			proto = t.spec.To
		}
		if root == nil {
			return &transport.Response{Protocol: proto, Error: fbErrWrapped}, fbErrWrapped
		}
		joined := errors.Join(root, fbErrWrapped)
		return &transport.Response{Protocol: proto, Error: joined}, joined
	}

	if log.IsDebug() {
		log.Debugf("UPSTREAM: %s fallback succeeded for %s via %s", parent.Protocol, qname, t.spec.To)
	}
	proto := parent.Protocol
	if t.spec.RewriteProto {
		proto = t.spec.To
	}
	return &transport.Response{Msg: fbResp.Msg, Protocol: proto}, nil
}

// ComposeStack wraps every Stack line in the defense pipeline: the
// datagram collect defense inside the cross-line fallback (ambiguous verdicts
// trigger the TCP upgrade), the cross-line fallback middleware inside (it
// retries the raw sibling line), and the 0x20 caps middleware outside (the
// mismatch retry re-runs the whole fallback path, exactly like the legacy
// dispatcher did).  Called once by the wiring, right after transport.NewStack.
func ComposeStack(s *transport.Stack) {
	// Snapshot raw lines first: LineNames iterates a map in arbitrary order,
	// so reading s.Line(spec.To) during wrapping could capture an already
	// CapsGuard-wrapped sibling and double-randomize fallback queries.
	names := s.LineNames()
	raw := make(map[string]transport.Transport, len(names))
	for _, name := range names {
		raw[name] = s.Line(name)
	}
	for _, name := range names {
		composed := raw[name]
		// The datagram collect defenses (spoof/hop, plus capsguard's
		// collect ride) sit INSIDE the fallback: their ambiguous verdicts
		// are exactly the TCP upgrade trigger, and their pool failures
		// fall through to the line's single-read discipline.  Only lines
		// exposing the pooled-socket capability get the guard.
		if dc, ok := composed.(transport.DatagramCollect); ok {
			composed = NewCollectGuard(composed, dc, s.Timeout())
		}
		if spec, ok := fallbackSpecs[name]; ok {
			specCopy := *spec
			specCopy.Timeout = s.Timeout()
			if fb := raw[specCopy.To]; fb != nil {
				composed = Fallback(&specCopy, fb)(composed)
			}
		}
		s.WrapLine(name, func(transport.Transport) transport.Transport {
			return NewCapsGuard(composed)
		})
	}
}
