package middleware

import (
	"context"
	"encoding/binary"
	"zjdns/edns"
	"zjdns/internal/log"
	"zjdns/internal/pool"
	"zjdns/server/handler"

	"codeberg.org/miekg/dns"
)

// Response finalises every response: pre-packed wires serve directly;
// anything else unpacks for modification and re-applies the negotiated EDNS
// options (ECS echo, cookie, EDE, padding, keepalive, NSID).  It sits inside
// Stats (the journal wraps the full chain) and outside EDNS.
// It always runs — for short-circuited and freshly resolved responses alike.
type Response struct {
	edns handler.EDNSHandler
}

// ednsState is the precomputed EDNS decision state for one response, computed
// once per response so the pre-packed fast path and finalizeResponse share it.
type ednsState struct {
	ecsOpt         *edns.ECSOption
	cookieStr      string
	clientWantsPad bool
	shouldAddEDNS  bool
	keepalive      uint16 // RFC 7828: >0 when the query negotiated and the transport is a stream
	nsid           bool   // RFC 5001: the query carried the NSID option
}

// Wrap implements Wrapper.
func (m *Response) Wrap(next handler.QueryHandler) handler.QueryHandler {
	return handler.QueryHandlerFunc(func(ctx context.Context, qctx *handler.QueryContext) error {
		err := next.ServeDNS(ctx, qctx)

		if qctx.Res == nil {
			return err
		}

		st := m.ednsStateFor(qctx)

		if qctx.Res.Data != nil {
			// Pre-packed response: when no EDNS option is needed, serve the
			// wire directly — only the client's message ID must be patched in
			// (bytes 0..1; the pre-packed wire carries the ID from cache
			// Set() time).  In debug mode the RESULT log reads RR fields, so
			// unpack for accurate counts.
			// RFC 6891 §6.1.3 (shouldAddEDNS = request had EDNS): every EDNS
			// client takes an OPT-bearing path — either the OPT-append fast
			// path below (wire free of DNSSEC proofs) or the unpack+filter
			// path (upstream queries always carry DO=1, so the raw cached
			// wire may contain RRSIG/NSEC/NSEC3/DNSKEY/DS, which a DO=0
			// client must not see — RFC 4035 §4.3).
			if !st.shouldAddEDNS && !log.IsDebug() &&
				!qctx.ResHasDNSSEC {
				patchPrePackedHeader(qctx.Res, qctx.Req)
				return err
			}
			// EDNS client, wire free of DNSSEC proofs: patch the header and
			// append the OPT RR straight onto the cached wire's spare
			// capacity — the answer RRsets are never unpacked or re-packed.
			// A DO=1 client also takes this path with a DNSSEC-bearing wire:
			// the RR filtering exists only to hide proofs from DO=0 clients
			// (RFC 4035 §4.3), and the OPT append already echoes the
			// client's DO (DNSSECOK below).  Measured on a signed cache-hit
			// domain: this path carried 57% of the process's cumulative
			// allocation objects (full Msg.Unpack of RRSIG-heavy answers per
			// query).  Falls back to the unpack path when the OPT does not
			// fit.
			if st.shouldAddEDNS && !log.IsDebug() && (!qctx.ResHasDNSSEC || qctx.ClientRequestedDNSSEC) && m.edns != nil {
				if appendPrePackedOPT(m, qctx, st) {
					patchPrePackedHeader(qctx.Res, qctx.Req)
					return err
				}
			}
			// EDNS options are needed — unpack the pre-built wire so the
			// EDNS + Pack pipeline below can modify the message.  TTLs were
			// already adjusted by buildFromPrePacked.
			if unpackErr := handler.UnpackPrePackedForModify(qctx); unpackErr != nil {
				if log.IsDebug() {
					log.Debugf("RESPONSE: unpack pre-packed response failed: %v", unpackErr)
				}
				qctx.Res.Rcode = dns.RcodeServerFailure
				return err
			}
		}

		m.finalizeResponse(qctx, st)
		return err
	})
}

// ednsStateFor assembles the EDNS decision state for a response from the
// qctx fields the EDNS middleware populated during its parse phase (which
// runs before every short-circuit — see EDNS.Wrap).  Response never re-parses
// the request.
func (m *Response) ednsStateFor(qctx *handler.QueryContext) ednsState {
	// RFC 6891 §6.1.1 + §7: an OPT is embedded in a response if and only if
	// the request carried one.  The fork folds the OPT into the header fields on
	// Unpack — a request with EDNS always has UDPSize >= MinMsgSize (512,
	// RFC 6891 §6.2.3) and a legacy request keeps UDPSize == 0 (see
	// edns.HasPaddingOption).  This is both the E2 gate (a bare-EDNS query
	// MUST get an OPT-bearing answer — §6.1.1) and the E3 gate: EDE (RFC
	// 8914) rides the OPT, so legacy clients never receive it, and the
	// legacy-client default padding is gone (padding needs an OPT, and
	// §6.1.3 forbids OPT to a request with none).  PADDING is attached only
	// for EDNS clients that opted in via the PADDING option.
	// RFC 7828 §3.2: a TCP client that includes the keepalive option is
	// answered with the server's current session idle timeout — only on
	// stream transports (elsewhere TCPKeepaliveTimeout is 0 and the option
	// is silently dropped, §3.3.1). The query necessarily carried an OPT to
	// hold the option.
	//
	// qctx.IsSecure is deliberately NOT part of shouldAddEDNS — including it
	// forced every TLS-family listener onto the unpack+re-Pack path
	// (R3-M1); padding is now gated on the client's own PADDING option.
	hasEDNS := qctx.Req.UDPSize != 0
	// RFC 7871 §7.3: the response MUST NOT contain an ECS option when the
	// query had none — an injected default (EDNS.Wrap) flows to upstream
	// queries only, never to the client echo.
	var ecsOpt *edns.ECSOption
	if qctx.ECSFromClient {
		ecsOpt = qctx.ECSOpt
	}
	keepalive := keepaliveFor(qctx)
	// RFC 5001 §2.2: option-in → option-out — NSID is emitted only for
	// queries that carried the option (any query payload ignored per
	// §2.2); emission additionally rides shouldAddEDNS (the RFC 6891
	// §6.1.3 OPT gate): a legacy client without an OPT never receives one.
	nsid := edns.QueryNSID(qctx.Req)
	return ednsState{
		ecsOpt:         ecsOpt,
		cookieStr:      qctx.CookieStr,
		clientWantsPad: qctx.ClientWantsPadding,
		shouldAddEDNS:  hasEDNS,
		keepalive:      keepalive,
		nsid:           nsid,
	}
}

func (m *Response) finalizeResponse(qctx *handler.QueryContext, st ednsState) {
	msg := qctx.Res
	req := qctx.Req
	if req == nil {
		// Defensive: the chain guarantees a request, but the Response
		// middleware must not crash on a nil req (the EDNS fallback
		// dereferences it).
		return
	}

	if st.ecsOpt != nil {
		if log.IsDebug() {
			log.Debugf("EDNS: response ECS: family=%d addr=%s/%d/%d from_client=%t",
				st.ecsOpt.Family, st.ecsOpt.Address, st.ecsOpt.SourcePrefix, st.ecsOpt.ScopePrefix, qctx.ECSOpt != nil)
		}
	}

	if st.shouldAddEDNS && m.edns != nil && !msgHasEDNSOptions(msg) {
		// Skip when the response already carries EDNS options: a BADCOOKIE
		// response built by the EDNS middleware applied its own
		// SUBNET/COOKIE/padding, and re-applying would duplicate options
		// inside a single OPT (RFC 7873: at most one COOKIE per message).
		m.edns.ApplyToMessage(msg, edns.MessageOptions{
			ECS:                st.ecsOpt,
			IsSecure:           qctx.IsSecure,
			Cookie:             st.cookieStr,
			EDE:                qctx.EDE,
			DNSSECOK:           qctx.ClientRequestedDNSSEC, // RFC 3225 §3: DO echo (pre-packed cache wire carries none)
			ClientWantsPadding: st.clientWantsPad,
			TCPKeepalive:       st.keepalive,
			NSID:               st.nsid,
		})
	}
}

// msgHasEDNSOptions reports whether the response already carries EDNS
// options in its OPT pseudo-record (including the BADVERS path's zero-byte
// PADDING carrier — RFC 7830 §4.4 allows at most one PADDING per message).
func msgHasEDNSOptions(msg *dns.Msg) bool {
	for _, rr := range msg.Pseudo {
		if _, ok := rr.(*dns.COOKIE); ok {
			return true
		}
		if _, ok := rr.(*dns.SUBNET); ok {
			return true
		}
		if _, ok := rr.(*dns.PADDING); ok {
			return true
		}
	}
	return false
}

// patchPrePackedHeader applies the per-request header bits straight onto a
// pre-packed wire: the client's message ID, and RD/AD/CD as the direct-serve
// path's builtFromPrePacked decision dictates.
func patchPrePackedHeader(res, req *dns.Msg) {
	// Header bytes sit behind Msg.Data's 2-byte length prefix.
	binary.BigEndian.PutUint16(res.Data[dns.MsgPrefixSize:dns.MsgPrefixSize+2], req.ID)
	// RFC 1035 §4.1.1: RD is copied from the query — the cached
	// wire carries RD from cache Set() time.
	if req.RecursionDesired {
		res.Data[dns.MsgPrefixSize+2] |= 0x01
	} else {
		res.Data[dns.MsgPrefixSize+2] &^= 0x01
	}
	// RFC 6840 §5.8: the stored wire never carries AD — apply the
	// gated AD decision (buildFromPrePacked's) here, on the wire,
	// or DO=0/AD-flagging clients would never see AD on cache hits.
	if res.AuthenticatedData {
		res.Data[dns.MsgPrefixSize+3] |= 0x20
	} else {
		res.Data[dns.MsgPrefixSize+3] &^= 0x20
	}
	// The stored wire's CD comes from the synthetic cache query —
	// copy the requester's CD like dnsutil.SetReply does on the
	// miss path.
	if req.CheckingDisabled {
		res.Data[dns.MsgPrefixSize+3] |= 0x10
	} else {
		res.Data[dns.MsgPrefixSize+3] &^= 0x10
	}
	// Keep the msg fields in step with the patched wire bits — downstream
	// readers (journal, tests) see the message, not the wire.
	res.RecursionDesired = req.RecursionDesired
	res.CheckingDisabled = req.CheckingDisabled
}

// appendPrePackedOPT serves an EDNS client straight from a cached wire free
// of DNSSEC proofs: the OPT RR is built once through the shared
// ApplyToMessage (the exact options the unpack path writes — ECS echo scope,
// cookie, EDE, keepalive, NSID, padding), packed by the fork's Pack on a
// wire-only scratch message (header + OPT, no RR sections), and copied onto
// the cached wire's spare capacity; ARCOUNT counts it.  False when the OPT
// did not fit or the pack failed — the caller falls back to unpacking.
func appendPrePackedOPT(m *Response, qctx *handler.QueryContext, st ednsState) bool {
	tmp := pool.DefaultMessage.Get()
	defer pool.DefaultMessage.Put(tmp)
	tmp.Rcode = qctx.Res.Rcode
	tmp.Data = pool.AcquireWire(512)
	m.edns.ApplyToMessage(tmp, edns.MessageOptions{
		ECS:                st.ecsOpt,
		IsSecure:           qctx.IsSecure,
		Cookie:             st.cookieStr,
		EDE:                qctx.EDE,
		DNSSECOK:           qctx.ClientRequestedDNSSEC, // RFC 3225 §3: DO echo
		ClientWantsPadding: st.clientWantsPad,
		TCPKeepalive:       st.keepalive,
		NSID:               st.nsid,
	})
	if err := tmp.Pack(); err != nil {
		return false
	}
	// Mirror the appended OPT on the response message: downstream readers
	// (the stats journal, tests) read the msg fields, not the wire.  The
	// option objects are ApplyToMessage's own allocations — never pooled
	// wire — so handing them over is safe while tmp returns to the pool.
	qctx.Res.UDPSize = tmp.UDPSize
	qctx.Res.Security = tmp.Security
	qctx.Res.Pseudo = tmp.Pseudo
	// tmp.Data = [2B total][12B header][OPT RR]; the OPT RR starts right
	// behind the header (the scratch message carries no question).
	total := int(binary.BigEndian.Uint16(tmp.Data))
	seg := tmp.Data[dns.MsgPrefixSize+dns.MsgHeaderSize : dns.MsgPrefixSize+total]

	data := qctx.Res.Data
	wireLen := int(binary.BigEndian.Uint16(data))
	if cap(data)-dns.MsgPrefixSize-wireLen < len(seg) {
		return false
	}
	// Extend the length past the cached wire first: copy's destination
	// slice clamps to len, and a zero-byte copy would leave the OPT region
	// as pool filler while the prefix still counts it.  The extension goes
	// back into qctx.Res.Data — the writer frames exactly len(Data).
	data = data[:dns.MsgPrefixSize+wireLen+len(seg)]
	qctx.Res.Data = data
	copy(data[dns.MsgPrefixSize+wireLen:], seg)
	//nolint:gosec // G115: the capacity gate above bounds wireLen+len(seg) by cap(data) <= 2048
	binary.BigEndian.PutUint16(data, uint16(wireLen+len(seg)))
	// ARCOUNT: grow by the one appended OPT — the cached wire may itself
	// carry additional records (Cache.Set keeps the upstream answer's
	// additional section, OPT-stripped), so this is += 1, never = 1.
	wire := data[dns.MsgPrefixSize:]
	binary.BigEndian.PutUint16(wire[10:12], binary.BigEndian.Uint16(wire[10:12])+1)
	return true
}
