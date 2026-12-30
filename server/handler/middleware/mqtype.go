package middleware

import (
	"context"
	"zjdns/cache"
	"zjdns/config"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/log"
	"zjdns/internal/stats"
	"zjdns/server/handler"
	"zjdns/server/resolver"

	"codeberg.org/miekg/dns"
)

// MQType implements RFC 10029 server-side MQTYPE-Query handling: a client may
// request additional RR types alongside the primary question via the
// MQTYPE-Query EDNS option (20); the server merges the responses for each
// additional type into a single reply and reports the completed types in the
// MQTYPE-Response option (21).
//
// The middleware runs after CacheStore (the primary response exists) but
// before Response (EDNS finalisation).  The merge is local in every mode
// (forwarding included) — each QTx resolves through the server's own
// upstreams, so the response supports MQTYPE regardless of upstream
// support.  The option is never passed through.

type MQType struct {
	store     cache.Store
	secondary *handler.Secondary
	// slots bounds the QTx resolution batches running concurrently across
	// queries.  A TC flood at a minimal UDPSize spawns one TC drain plus up
	// to DefaultMQTypeMaxQTx QTx goroutines per query, each living up to
	// DefaultMQTypeResolveTimeout — without a cap the steady-state
	// goroutine population grows at the attacker's send rate (§5:
	// background tasks with no admission cap).  A full slot set degrades
	// gracefully: the response carries the empty MQRESPONSE support signal
	// with no merged types.
	slots chan struct{}
}

// qtResult is one prefetched additional-QTYPE resolution.
type qtResult struct {
	qt uint16
	qr *resolver.QueryResult
}

type mqtypeError string

// mqtypeEDNSOverhead is the worst-case EDNS/MQTYPE-Response option overhead
// reserved in the merge budget so the post-merge wire cannot exceed the
// client's UDP size (RFC 10029 §3.4).
const mqtypeEDNSOverhead = 64

// DefaultMQTypeQTxConcurrency bounds the concurrent QTx batches across
// queries (§5: background tasks with no admission cap).
const DefaultMQTypeQTxConcurrency = 64

var (
	errMQTypeOpcode      = mqtypeError("MQTYPE-Query with non-QUERY opcode")
	errMQTypeNoQuestion  = mqtypeError("MQTYPE-Query without a question")
	errMQTypeEmpty       = mqtypeError("MQTYPE-Query with empty type list")
	errMQTypePrimaryMeta = mqtypeError("MQTYPE-Query with non-data primary type")
	errMQTypeMeta        = mqtypeError("MQTYPE-Query with a Meta/QTYPE in the list")
	errMQTypeDuplicate   = mqtypeError("MQTYPE-Query with duplicate type")
)

func (e mqtypeError) Error() string { return string(e) }

// Wrap implements Wrapper.
func (m *MQType) Wrap(next handler.QueryHandler) handler.QueryHandler {
	return handler.QueryHandlerFunc(func(ctx context.Context, qctx *handler.QueryContext) error {
		mqQuery, hasMQ, invalid := findMQQUERY(qctx.Req.Pseudo)
		// RFC 10029 §3.3: a second MQTYPE-Query or an inbound
		// MQTYPE-Response → FORMERR, without resolving.
		if invalid {
			if log.IsDebug() {
				log.Debugf("MQTYPE: rejecting invalid MQTYPE option: mq=%v", mqQuery)
			}
			msg := handler.BuildResponseMsg(qctx.Req)
			msg.Rcode = dns.RcodeFormatError
			qctx.Result = stats.ResultRejected
			qctx.Res = msg
			return nil
		}
		if !hasMQ {
			return next.ServeDNS(ctx, qctx)
		}
		if qerr := m.validate(qctx, mqQuery); qerr != nil {
			if log.IsDebug() {
				log.Debugf("MQTYPE: rejecting invalid MQTYPE-Query: %v", qerr)
			}
			msg := handler.BuildResponseMsg(qctx.Req)
			msg.Rcode = dns.RcodeFormatError
			qctx.Result = stats.ResultRejected
			qctx.Res = msg
			return nil
		}

		// The QTx lookups reach the resolver directly, ahead of the
		// terminal's class gate.  CHAOS is served by zone rules alone — its
		// option is neither merged here nor fanned out to upstreams; the
		// query travels on and the terminal refuses it.
		if qctx.Qclass != dns.ClassINET {
			return next.ServeDNS(ctx, qctx)
		}

		// RFC 10029 §3.4 resolves the additional QTx types for the merge.
		// The spawn deliberately waits for the primary verdict: launched
		// BEFORE next.ServeDNS, a query the ACL or a zone rule REFUSES
		// still drove up to DefaultMQTypeMaxQTx upstream resolutions — the
		// upstream learned the name the policy exists to keep it from
		// seeing, and the load amplified at an attacker-chosen rate.  The
		// trade: an accepted MQTYPE query now pays the QTx round trips
		// after the primary instead of alongside it (policy correctness
		// outranks the parallelism optimization).  Each QTx is detached
		// from the request lifecycle and bounded by its own timeout (§4
		// amplification bound); on a failed primary nothing spawns at all.
		err := next.ServeDNS(ctx, qctx)
		if qctx.Res == nil {
			return err
		}

		// A locally-rejected or failed primary (REFUSED from ACL/policy,
		// FORMERR, SERVFAIL…) is never extended: the merge's RCODE gate
		// drops every QTx result against such a primary, and with the spawn
		// gated on the verdict no QTx resolution runs for a refused query.
		// RFC 10029 §3.4: the MQTYPE-Response option MUST still be returned
		// (empty list — support signal, no type completes).
		if qctx.Res.Rcode != dns.RcodeSuccess && qctx.Res.Rcode != dns.RcodeNameError {
			if log.IsDebug() {
				log.Debugf("MQTYPE: primary rcode=%s — skipping additional-type merge", dns.RcodeToString[qctx.Res.Rcode])
			}
			qctx.Res.Pseudo = append(qctx.Res.Pseudo, &dns.MQRESPONSE{})
			return err
		}

		qtTypes := mqQuery.Types
		if len(qtTypes) > config.DefaultMQTypeMaxQTx {
			qtTypes = qtTypes[:config.DefaultMQTypeMaxQTx]
		}
		// Capture the values the QTx goroutines need before launching them:
		// they outlive this handler's return, and qctx is recycled to the
		// pool as soon as ServeDNS returns — goroutines capture only values,
		// never the QueryContext itself.
		qname, qclass := qctx.Qname, qctx.Qclass
		ecsOpt := qctx.ECSOpt
		qtResults := make(chan qtResult, len(qtTypes))
		if !m.acquireBatchSlot() {
			// At the concurrency cap: degrade to the support signal, no
			// merged types — the bounded alternative is dropping queries.
			qctx.Res.Pseudo = append(qctx.Res.Pseudo, &dns.MQRESPONSE{})
			return err
		}
		defer m.releaseBatchSlot()
		for _, qt := range qtTypes {
			go func() { //nolint:gosec // G118: QTx must detach from the request lifecycle (RFC 10029 §4) — a near-deadline request ctx must not abort the fresh QTx budget
				defer zdnsutil.HandlePanic("MQTYPE QTx prefetch")
				qtCtx, qtCancel := context.WithTimeout(context.WithoutCancel(ctx), config.DefaultMQTypeResolveTimeout)
				defer qtCancel()
				// Send from a defer: the merge loop below receives exactly
				// len(types) results unconditionally, so a panic between
				// spawn and send (recovered by HandlePanic) must still
				// deliver a nil-result slot or the handler goroutine hangs
				// forever.
				res := qtResult{qt: qt}
				defer func() { qtResults <- res }()
				res.qr = m.secondary.Lookup(qtCtx, qname, qt, qclass, ecsOpt)
			}()
		}

		// Merge locally in every mode — forwarding too.  ZJDNS is a full
		// resolver: each QTx is resolved through the shared secondary
		// lookup (m.secondary.Lookup), so the response supports MQTYPE
		// even when no hop in the chain does.  The option is never passed
		// through.
		m.merge(qctx, mqQuery, qtResults)
		return err
	})
}

// acquireBatchSlot takes the batch's concurrency slot (non-blocking).
func (m *MQType) acquireBatchSlot() bool {
	if m.slots == nil {
		// Tests build &MQType{...} literals without slots; production
		// initializes at chain assembly (single-goroutine), so this lazy
		// allocation never races there.
		m.slots = make(chan struct{}, DefaultMQTypeQTxConcurrency)
	}
	select {
	case m.slots <- struct{}{}:
		return true
	default:
		return false
	}
}

func (m *MQType) releaseBatchSlot() {
	<-m.slots
}

// validate applies RFC 10029 §3.3: the server MUST return FORMERR for
// malformed MQTYPE-Query options.
func (m *MQType) validate(qctx *handler.QueryContext, mq *dns.MQQUERY) error {
	if qctx.Req.Opcode != dns.OpcodeQuery {
		return errMQTypeOpcode
	}
	if len(qctx.Req.Question) == 0 {
		return errMQTypeNoQuestion
	}
	if len(mq.Types) == 0 {
		return errMQTypeEmpty
	}
	primary := dns.RRToType(qctx.Req.Question[0])
	if _, meta := config.MQTypeMetaTypes[primary]; meta {
		return errMQTypePrimaryMeta
	}
	seen := make(map[uint16]struct{}, len(mq.Types)+1)
	seen[primary] = struct{}{}
	for _, qt := range mq.Types {
		if _, meta := config.MQTypeMetaTypes[qt]; meta {
			return errMQTypeMeta
		}
		if _, dup := seen[qt]; dup {
			return errMQTypeDuplicate
		}
		seen[qt] = struct{}{}
	}
	return nil
}

// findMQQUERY returns the single MQTYPE-Query option from Pseudo.  present
// reports whether a MQTYPE-Query exists at all; invalid reports a second
// MQTYPE-Query or an inbound MQTYPE-Response — both are RFC 10029 §3.3
// FORMERR conditions and the caller must not proceed.
func findMQQUERY(pseudo []dns.RR) (mq *dns.MQQUERY, present, invalid bool) {
	for _, rr := range pseudo {
		switch opt := rr.(type) {
		case *dns.MQQUERY:
			if mq != nil {
				invalid = true // more than one MQTYPE-Query
			}
			mq = opt
		case *dns.MQRESPONSE:
			invalid = true // MQTYPE-Response in an inbound message
		}
	}
	return mq, mq != nil, invalid
}
