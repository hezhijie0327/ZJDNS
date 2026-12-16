package middleware

import (
	"context"
	"net"
	"zjdns/config"
	"zjdns/edns"
	"zjdns/internal/log"
	"zjdns/internal/pool"
	"zjdns/internal/stats"
	"zjdns/server/handler"

	"codeberg.org/miekg/dns"
)

// EDNS parses EDNS options (ECS, Cookie, DNSSEC OK) from the
// incoming request and validates the DNS Cookie per RFC 7873.  Invalid
// cookies receive a BADCOOKIE response.
type EDNS struct {
	edns handler.EDNSHandler
}

// fallbackClientIP substitutes for a nil client address (unix-domain /
// internal callers) in server-cookie HMACs — pre-parsed to avoid per-query
// allocation.
var fallbackClientIP = net.ParseIP(config.FallbackClientIP)

// Wrap implements Wrapper.
//
// Parse-then-validate: every qctx EDNS field (ClientRequestedDNSSEC, ECSOpt,
// CookieOpt, ClientWantsPadding) is populated BEFORE any short-circuit
// returns, so the Response middleware reads qctx state only — it never
// re-parses the request, whatever path a query takes through this layer.
// (The full request unpack happens at the pipeline entry, in
// Handler.ServeDNS.)
func (m *EDNS) Wrap(next handler.QueryHandler) handler.QueryHandler {
	return handler.QueryHandlerFunc(func(ctx context.Context, qctx *handler.QueryContext) error {
		req := qctx.Req

		// ── Parse phase ──────────────────────────────────────────────────

		qctx.ClientRequestedDNSSEC = req.Security
		qctx.ECSOpt = m.edns.ParseFromDNS(req)
		// RFC 7871 §7.3: the response carries ECS only when the query did —
		// the default-ECS injection below flows to upstream queries only.
		qctx.ECSFromClient = qctx.ECSOpt != nil
		if qctx.ECSOpt != nil {
			if log.IsDebug() {
				log.Debugf("EDNS: client ECS parsed: family=%d addr=%s/%d/%d",
					qctx.ECSOpt.Family, qctx.ECSOpt.Address, qctx.ECSOpt.SourcePrefix, qctx.ECSOpt.ScopePrefix)
			}
		} else if log.IsDebug() {
			log.Debugf("EDNS: no ECS from client")
		}
		var cookieMalformed bool
		qctx.CookieOpt, cookieMalformed = m.edns.ParseCookie(req)
		qctx.ClientWantsPadding = edns.HasPaddingOption(req)

		// ── Validation short-circuits (rejection-precedence order) ───────

		// RFC 6891 §6.1.3 MUST: a request carrying an unsupported EDNS
		// version is answered with RCODE=BADVERS and an OPT that carries the
		// version this responder supports (0). Unpack folds the OPT version
		// into req.Version. The OPT itself is emitted at pack time whenever
		// the extended rcode (Rcode=16) or the payload size demands it — no
		// PADDING carrier is needed.  Padding applies only on a secure
		// transport when the query opted in (RFC 7830 §4/§6; RFC 8467 §4.1
		// sizes the block).
		if req.Version != 0 {
			if log.IsDebug() {
				log.Debugf("EDNS: unsupported EDNS version %d from %s, returning BADVERS", req.Version, qctx.ClientIP)
			}
			msg := handler.BuildResponseMsg(req)
			msg.Rcode = dns.RcodeBadVers
			msg.UDPSize = pool.UDPBufferSize
			edns.PadResponse(msg, qctx.IsSecure, qctx.ClientWantsPadding)
			// PadResponse packs to size the alignment — but a populated Data
			// would make the Response middleware treat the message as a
			// pre-packed cache wire and unpack it.  The PADDING bytes live on
			// in msg.Pseudo, so the bridge's re-pack reproduces the exact
			// (aligned) wire size.
			msg.Data = nil
			qctx.Res = msg
			return nil
		}

		// RFC 7871 §6: reject malformed ECS options with FORMERR. The
		// malformed state must be cleared and the SUBNET stripped from
		// Pseudo: the Response middleware applies qctx.ECSOpt to every
		// non-BADCOOKIE response, which would echo the invalid option back
		// to the client.
		if qctx.ECSOpt != nil && !qctx.ECSOpt.IsValid() {
			if log.IsDebug() {
				log.Debugf("EDNS: malformed ECS option from %s", qctx.ClientIP)
			}
			qctx.ECSOpt = nil
			pseudo := qctx.Req.Pseudo[:0]
			for _, opt := range qctx.Req.Pseudo {
				if _, isSubnet := opt.(*dns.SUBNET); !isSubnet {
					pseudo = append(pseudo, opt)
				}
			}
			qctx.Req.Pseudo = pseudo
			msg := handler.BuildResponseMsg(req)
			msg.Rcode = dns.RcodeFormatError
			qctx.Result = stats.ResultRejected
			qctx.Res = msg
			return nil
		}

		// RFC 7873 §5.2.2: a malformed client cookie is rejected with
		// FORMERR, not silently treated as absent.
		if cookieMalformed {
			if log.IsDebug() {
				log.Debugf("EDNS: malformed client cookie from %s", qctx.ClientIP)
			}
			msg := handler.BuildResponseMsg(req)
			msg.Rcode = dns.RcodeFormatError
			qctx.Result = stats.ResultRejected
			qctx.Res = msg
			return nil
		}

		cookieOpt := qctx.CookieOpt

		// RFC 7873 §5.2.2: a COOKIE option carrying a server part is legal
		// for RDATA lengths 16-40 — the server cookie runs 8-32 bytes (§2;
		// RFC 9018's IANA note repeats the 8-32 limit and amends no option
		// length).  RDATA 9-15 (server part 1-7) and >40 are malformed →
		// FORMERR.  A server cookie ≠ 16 bytes within the legal range is an
		// invalid server cookie → BADCOOKIE (§5.2.4).
		if cookieOpt != nil && len(cookieOpt.ServerCookie) > 0 {
			total := edns.DefaultCookieClientLen + len(cookieOpt.ServerCookie)
			if total < edns.DefaultCookieServerLen || total > edns.MaxCookieLen {
				if log.IsDebug() {
					log.Debugf("EDNS: malformed cookie option length %d from %s, returning FORMERR", total, qctx.ClientIP)
				}
				msg := handler.BuildResponseMsg(req)
				msg.Rcode = dns.RcodeFormatError
				qctx.Result = stats.ResultRejected
				qctx.Res = msg
				return nil
			}
			if len(cookieOpt.ServerCookie) != edns.DefaultCookieServerLen && !edns.IsStreamTransport(qctx.Protocol) {
				// RFC 7873 §5.2.3: process normally over stream transports.
				if log.IsDebug() {
					log.Debugf("EDNS: bad server cookie length %d (expected %d) from %s, returning BADCOOKIE", len(cookieOpt.ServerCookie), edns.DefaultCookieServerLen, qctx.ClientIP)
				}
				qctx.Result = stats.ResultBadcookie
				qctx.Res = m.buildBadCookieResponse(req, qctx.ClientIP, cookieOpt, qctx.ECSOpt, qctx.ClientWantsPadding, keepaliveFor(qctx), qctx.ClientRequestedDNSSEC)
				return nil
			}
		}

		// RFC 7873: Full server cookie (16 bytes) → cryptographic validation.
		var cookieStatus edns.CookieValStatus
		if cookieOpt != nil && len(cookieOpt.ServerCookie) == edns.DefaultCookieServerLen {
			cookieStatus = m.edns.IsServerCookieValid(qctx.ClientIP, cookieOpt.ClientCookie, cookieOpt.ServerCookie)
			if cookieStatus == edns.CookieExpired || cookieStatus == edns.CookieFuture || cookieStatus == edns.CookieInvalid {
				// RFC 7873 §5.2.3/§5.2.4: over a stream transport the
				// server SHOULD choose to process the query normally — the
				// connection is already authenticated at the transport
				// layer, and BADCOOKIE over TCP would set up a retry loop
				// with clients that retry over the same stream.
				if edns.IsStreamTransport(qctx.Protocol) {
					if log.IsDebug() {
						log.Debugf("EDNS: bad server cookie (status=%d) from %s over %s — processed normally per RFC 7873 §5.2.3", cookieStatus, qctx.ClientIP, qctx.Protocol)
					}
				} else {
					if log.IsDebug() {
						log.Debugf("EDNS: bad server cookie (status=%d) from %s, returning BADCOOKIE", cookieStatus, qctx.ClientIP)
					}
					qctx.Result = stats.ResultBadcookie
					qctx.Res = m.buildBadCookieResponse(req, qctx.ClientIP, cookieOpt, qctx.ECSOpt, qctx.ClientWantsPadding, keepaliveFor(qctx), qctx.ClientRequestedDNSSEC)
					return nil
				}
			}
		}

		// ── Post-validation state ────────────────────────────────────────

		// Compute the response COOKIE string once here and cache it in
		// qctx.CookieStr — the Response middleware never re-runs the
		// server-cookie HMAC per response.
		qctx.CookieStr = m.cookieResponseStr(cookieOpt, qctx.ClientIP, cookieStatus)

		// Apply default ECS if no ECS was sent: RFC 7871 §7.1.1 — FAMILY
		// follows the client address (public clients derive the option,
		// /24 //56); private or absent clients take the egress subnet of
		// the same family.
		if qctx.ECSOpt == nil {
			qctx.ECSOpt = m.edns.ECSForClient(qctx.ClientIP)
			if qctx.ECSOpt != nil {
				if log.IsDebug() {
					log.Debugf("EDNS: using default ECS: family=%d addr=%s/%d/%d",
						qctx.ECSOpt.Family, qctx.ECSOpt.Address, qctx.ECSOpt.SourcePrefix, qctx.ECSOpt.ScopePrefix)
				}
			}
		}

		// RFC 7871 §7.1.1: keep the clamped ECS actually sent upstream —
		// CacheStore verifies the upstream's echo against THIS copy (§7.3:
		// the "query" is the query we sent), never the client's wider
		// original, or a §7.2.2-compliant authority echoing the clamped /24
		// would false-fail against a client /32.
		qctx.ECSOutbound = edns.OutboundECS(qctx.ECSOpt)

		// RFC 6975: preserve the client's algorithm-understanding options —
		// Resolution rides them on the Question, and the resolver unions them
		// with its own lists when it validates (§4.2.1 MUST) or relays them
		// verbatim when it does not (§4.2.2 MUST).  They never appear in the
		// response to the client (§4.2.1 MUST NOT).
		qctx.AlgoSignal = edns.ParseAlgoSignal(qctx.Req)

		return next.ServeDNS(ctx, qctx)
	})
}

// keepaliveFor computes the RFC 7828 response option value for a query that
// negotiated TCP keepalive on a stream transport (0 otherwise) — shared by
// the EDNS middleware's BADCOOKIE paths and the Response middleware's
// general path (one computation, two consumers).
func keepaliveFor(qctx *handler.QueryContext) uint16 {
	if edns.QueryTCPKeepalive(qctx.Req) {
		return edns.TCPKeepaliveTimeout(qctx.Protocol)
	}
	return 0
}

func (m *EDNS) buildBadCookieResponse(req *dns.Msg, clientIP net.IP, cookieOpt *edns.CookieOption, ecsOpt *edns.ECSOption, wantsPadding bool, keepalive uint16, dnssecOK bool) *dns.Msg {
	msg := handler.BuildResponseMsg(req)
	msg.Rcode = dns.RcodeBadCookie
	if cookieOpt == nil {
		// RFC 7873 §5.2.2: nothing to echo — FORMERR. Kept separate from the
		// length check: logging len(cookieOpt.ClientCookie) on the nil path
		// would dereference a nil pointer.
		if log.IsDebug() {
			log.Debugf("EDNS: missing client cookie from %s, returning FORMERR", clientIP)
		}
		msg.Rcode = dns.RcodeFormatError
		return msg
	}
	if len(cookieOpt.ClientCookie) != edns.DefaultCookieClientLen {
		// RFC 7873 §5.3: the echoed client cookie must be exactly 8 octets.
		if log.IsDebug() {
			log.Debugf("EDNS: bad cookie length %d from %s, returning FORMERR", len(cookieOpt.ClientCookie), clientIP)
		}
		msg.Rcode = dns.RcodeFormatError
		return msg
	}

	serverCookie := m.edns.GenerateServerCookie(clientIP, cookieOpt.ClientCookie)
	cookieStr := edns.BuildCookieResponse(cookieOpt.ClientCookie, serverCookie)

	// dnssecOK echoes the query's DO bit (RFC 3225 §3): the Response
	// middleware skips this message (COOKIE already present), so the echo
	// must ride the apply here.
	m.edns.ApplyToMessage(msg, edns.MessageOptions{ECS: ecsOpt, Cookie: cookieStr, DNSSECOK: dnssecOK, ClientWantsPadding: wantsPadding, TCPKeepalive: keepalive})
	return msg
}

// cookieResponseStr computes the COOKIE string for the response ("" when the
// option is absent or the client cookie malformed).  Called once per query
// during EDNS validation; the result is cached in qctx.CookieStr so the
// Response middleware never re-runs the HMAC.  validatedStatus carries the
// verification result for a full 16-byte server cookie (CookieValStatus zero
// value = not verified here, i.e. client-only cookie).
func (m *EDNS) cookieResponseStr(cookieOpt *edns.CookieOption, clientIP net.IP, validatedStatus edns.CookieValStatus) string {
	if cookieOpt == nil {
		return ""
	}
	if clientIP == nil {
		clientIP = fallbackClientIP
	}
	if len(cookieOpt.ClientCookie) != edns.DefaultCookieClientLen {
		if log.IsDebug() {
			log.Debugf("EDNS: invalid client cookie length %d (expected %d)", len(cookieOpt.ClientCookie), edns.DefaultCookieClientLen)
		}
		return ""
	}

	var serverCookie []byte
	if len(cookieOpt.ServerCookie) == edns.DefaultCookieServerLen {
		if validatedStatus == edns.CookieValid || validatedStatus == edns.CookieValidRenew {
			serverCookie = cookieOpt.ServerCookie
		} else {
			serverCookie = m.edns.GenerateServerCookie(clientIP, cookieOpt.ClientCookie)
		}
	} else {
		serverCookie = m.edns.GenerateServerCookie(clientIP, cookieOpt.ClientCookie)
	}
	if serverCookie == nil {
		return ""
	}
	return edns.BuildCookieResponse(cookieOpt.ClientCookie, serverCookie)
}
