package middleware

import (
	"context"
	"encoding/binary"
	"zjdns/edns"
	"zjdns/internal/log"
	"zjdns/server/handler"

	"codeberg.org/miekg/dns"
)

// Response finalises every response: pre-packed wires serve directly;
// anything else unpacks for modification and re-applies the negotiated EDNS
// options (ECS echo, cookie, EDE, padding, keepalive, NSID).  It sits inside
// Stats (the journal wraps the full chain) and outside EDNS.
// (ECS, Cookie, EDE, padding, TCP keepalive) to the final response.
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
			// client takes the unpack path — the response must carry an OPT.
			// The wire fast path therefore only serves legacy (no-EDNS)
			// clients: the wire must be free of DNSSEC proofs (upstream
			// queries always carry DO=1, so the raw cached wire may contain
			// RRSIG/NSEC/NSEC3/DNSKEY/DS) — otherwise the unpack+filter path
			// below runs.
			if !st.shouldAddEDNS && !log.IsDebug() &&
				!qctx.ResHasDNSSEC {
				// Header bytes sit behind Msg.Data's 2-byte length prefix.
				binary.BigEndian.PutUint16(qctx.Res.Data[dns.MsgPrefixSize:dns.MsgPrefixSize+2], qctx.Req.ID)
				// RFC 1035 §4.1.1: RD is copied from the query — the cached
				// wire carries RD from cache Set() time.
				if qctx.Req.RecursionDesired {
					qctx.Res.Data[dns.MsgPrefixSize+2] |= 0x01
				} else {
					qctx.Res.Data[dns.MsgPrefixSize+2] &^= 0x01
				}
				// RFC 6840 §5.8: the stored wire never carries AD — apply the
				// gated AD decision (buildFromPrePacked's) here, on the wire,
				// or DO=0/AD-flagging clients would never see AD on cache hits.
				if qctx.Res.AuthenticatedData {
					qctx.Res.Data[dns.MsgPrefixSize+3] |= 0x20
				} else {
					qctx.Res.Data[dns.MsgPrefixSize+3] &^= 0x20
				}
				// The stored wire's CD comes from the synthetic cache query —
				// copy the requester's CD like dnsutil.SetReply does on the
				// miss path.
				if qctx.Req.CheckingDisabled {
					qctx.Res.Data[dns.MsgPrefixSize+3] |= 0x10
				} else {
					qctx.Res.Data[dns.MsgPrefixSize+3] &^= 0x10
				}
				return err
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
	// RFC 6891 §6.1.3: an OPT is embedded in a response if and only if the
	// request carried one.  The fork folds the OPT into the header fields on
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
			Security:           qctx.ClientRequestedDNSSEC, // RFC 3225 §3: DO echo (pre-packed cache wire carries none)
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
