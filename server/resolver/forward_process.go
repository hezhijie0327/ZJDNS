// Upstream response processing: the per-server result funnel (first-win
// race, NXDOMAIN secondary fallback, CIDR filtering, EDE capture) and the
// recursive-mode hand-off.

package resolver

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"zjdns/config"
	"zjdns/edns"
	"zjdns/internal/log"
	"zjdns/internal/pool"
	"zjdns/server/resolver/dnssec"
	transport "zjdns/server/transport"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

type forwardDNSSECOutcome struct {
	validated       bool
	cryptoValidated bool
	// adSuppressed: RFC 5155 §9.2 / RFC 4035 §3.2.3 — the proof verified,
	// the AD bit alone is ineligible (opt-out / cross-zone skip).  Carried
	// to QueryResult.DNSSECADSuppressed so the response builders keep AD
	// off while the answer stays validated (and ordinally cacheable).
	adSuppressed bool
	denialProof  []dns.RR
	edeCode      uint16
	signer       string
	keyTag       uint16
	rejected     bool
}

// captureUpstreamEDE extracts the EDE option from an upstream response for
// passthrough to downstream clients. Upstream resolvers attach EDE codes
// (e.g. DNSSEC Bogus) to any rcode. The copied EDE is RETURNED so the caller
// carries it per-goroutine into its own result — reloading the shared atomic
// at send time can attribute a DIFFERENT upstream's EDE to the winning
// response (a slower SERVFAIL/DNSSEC-bogus responder could Store after this
// one captured). The atomic is still updated for the all-servers-failed
// fallback path.
func captureUpstreamEDE(lastEDE *atomic.Pointer[dns.EDE], resp *dns.Msg, serverAddr string) *dns.EDE {
	if resp == nil {
		return nil
	}
	// RFC 8914 §3.2 allows multiple EDE options in one response.  The ZJDNS
	// private fallback no-cache mark (65280) loses its meaning if it is not
	// the picked option — two chained ZJDNS instances with a plain
	// forwarding resolver between them append their own EDE, so scan all
	// options and prefer the private mark over the positional first.
	var picked, first *dns.EDE
	for _, rr := range resp.Pseudo {
		ede, ok := rr.(*dns.EDE)
		if !ok {
			continue
		}
		// Copy the EDE out of the pooled response — the source server
		// stays in the Debug log, not in client-facing ExtraText.
		copied := &dns.EDE{InfoCode: ede.InfoCode, ExtraText: ede.ExtraText}
		if first == nil {
			first = copied
		}
		if picked == nil && edns.IsZJDNSNoCacheEDE(copied) {
			picked = copied
		}
	}
	if picked == nil {
		picked = first
	}
	if picked != nil {
		lastEDE.Store(picked)
		if log.IsDebug() {
			log.Debugf("UPSTREAM: captured EDE %d (%s) from %s (rcode=%s)",
				picked.InfoCode, dns.ExtendedErrorToString[picked.InfoCode], serverAddr, dns.RcodeToString[resp.Rcode])
		}
	}
	return picked
}

// isSecureUpstream reports whether an upstream uses an encrypted transport
// where hijacking is impossible and first-wins needs no defense gating.
// DNSCrypt carries its own crypto on the DNS layer — not a TLS transport.
func isSecureUpstream(server *config.UpstreamServer) bool {
	return config.IsSecureProtocol(server.Protocol) &&
		server.Protocol != config.ProtoDNSCrypt &&
		server.Protocol != config.ProtoDNSCryptTCP
}

func (r *Resolver) filterRecordsByCIDR(records []dns.RR, matchTags []string) ([]dns.RR, bool) {
	if r.cidr == nil || len(matchTags) == 0 {
		return records, false
	}

	// Pre-filter tags: keep only those that have CIDR rules so we call
	// HasIPTag once per tag instead of once per record per tag.
	type tagKey struct {
		raw string
	}
	ipTags := make([]tagKey, 0, len(matchTags))
	for _, t := range matchTags {
		name := t
		if t != "" && t[0] == '!' {
			name = t[1:]
		}
		if r.cidr.HasIPTag(name) {
			ipTags = append(ipTags, tagKey{raw: t})
		}
	}

	filtered := make([]dns.RR, 0, len(records))
	for _, rr := range records {
		var ip net.IP
		switch record := rr.(type) {
		case *dns.A:
			ip = net.IP(record.Addr.AsSlice())
		case *dns.AAAA:
			ip = net.IP(record.Addr.AsSlice())
		default:
			filtered = append(filtered, rr)
			continue
		}

		// AND semantics: every pre-filtered tag must be satisfied —
		// accept-on-first-match would let a record inside tagB but outside
		// tagA bypass a negated '!tagA' rule.
		accepted := len(ipTags) == 0
		ipStr := ip.String()
		for _, t := range ipTags {
			matched, exists := r.cidr.MatchIP(ipStr, t.raw)
			if !exists {
				return nil, true
			}
			if !matched {
				accepted = false
				break
			}
		}
		if accepted {
			filtered = append(filtered, rr)
		}
	}
	if len(filtered) == 0 {
		return nil, true
	}
	return filtered, false
}

// forwardDNSSECEnabled reports whether forwarding upstreams run full local
// cryptographic DNSSEC chain validation (trust anchors loaded).
func (r *Resolver) forwardDNSSECEnabled() bool {
	return r.validator != nil && r.validator.Crypto != nil && r.validator.Crypto.HasTrustAnchors()
}

// validateForwardResponse validates a forwarding upstream's response against
// the root trust anchors by issuing auxiliary DO=1, CD=1 DS/DNSKEY lookups
// through the same upstream server.
func (r *Resolver) validateForwardResponse(ctx context.Context, resp *dns.Msg, server *config.UpstreamServer) dnssec.ChainResult {
	lookup := func(lctx context.Context, name string, qtype uint16) (*dns.Msg, error) {
		qctx, cancel := context.WithTimeout(lctx, config.DefaultDNSQueryTimeout)
		defer cancel()
		q := pool.DefaultMessage.Get()
		defer pool.DefaultMessage.Put(q)
		dnsutil.SetQuestion(q, dnsutil.Fqdn(name), qtype)
		q.RecursionDesired = true
		q.CheckingDisabled = true
		q.Security = true
		q.UDPSize = pool.UDPBufferSize

		res := r.queryClient.ExecuteQuery(qctx, q, server)
		if res.Error != nil {
			return nil, res.Error
		}
		if res.Response == nil {
			return nil, errors.New("empty response")
		}
		defer pool.DefaultMessage.Put(res.Response)
		// Detach RR slices from the pooled message before returning it to the
		// pool so the validator never reads a recycled msg header.
		return &dns.Msg{
			Rcode: res.Response.Rcode, Truncated: res.Response.Truncated,
			Question: append([]dns.RR(nil), res.Response.Question...),
			Answer:   append([]dns.RR(nil), res.Response.Answer...),
			Ns:       append([]dns.RR(nil), res.Response.Ns...),
			Extra:    append([]dns.RR(nil), res.Response.Extra...),
		}, nil
	}
	return r.validator.Crypto.ValidateResponse(ctx, resp, server.Address, lookup)
}

func (r *Resolver) checkForwardDNSSEC(ctx context.Context, resp *dns.Msg, server *config.UpstreamServer, question Question, dnssecFailure *atomic.Pointer[dnssecFailureCapture]) forwardDNSSECOutcome {
	if !r.forwardDNSSECEnabled() {
		// Without local trust anchors (e.g. minimal unit-test resolvers), never
		// trust an upstream's AD flag — leave the response unvalidated.
		return forwardDNSSECOutcome{}
	}

	chainRes := r.validateForwardResponse(ctx, resp, server)
	switch chainRes.Status {
	case dnssec.ChainSecure:
		// The crypto verified — RFC 5155 §9.2 denies only the AD bit on an
		// opt-out (or asterisk) proof, not the validation itself: validated
		// stays true so ordinary caching applies, and the flag rides to the
		// response builders.  Folding it into validated=false misclassified
		// every .com/.net opt-out denial as a failure (EDE 10, uncacheable).
		if log.IsDebug() {
			log.Debugf("SECURITY: forward DNSSEC validated %s via %s (ad=%t)", question.Name, server.Address, !chainRes.ADSuppressed)
		}
		var proof []dns.RR
		if !chainRes.ADSuppressed {
			// RFC 8198 §5.2: only non-Opt-Out (AD-eligible) denials feed
			// aggressive negative caching.
			proof = chainRes.DenialProof
		}
		return forwardDNSSECOutcome{
			validated:       true,
			cryptoValidated: true,
			adSuppressed:    chainRes.ADSuppressed,
			denialProof:     proof,
		}
	case dnssec.ChainInsecure:
		if log.IsDebug() {
			log.Debugf("SECURITY: forward DNSSEC insecure delegation for %s via %s: %v", question.Name, server.Address, chainRes.Err)
		}
		return forwardDNSSECOutcome{}
	case dnssec.ChainSkipped:
		return forwardDNSSECOutcome{}
	default:
		if server.EnforcesDNSSEC() && !question.CD {
			dnssecFailure.Store(&dnssecFailureCapture{
				ede:    chainRes.EDECode,
				signer: chainRes.Signer,
				keyTag: chainRes.KeyTag,
			})
			if log.IsDebug() {
				log.Debugf("SECURITY: forward DNSSEC validation failed for %s via %s (ede=%d) — rejecting: %v",
					question.Name, server.Address, chainRes.EDECode, chainRes.Err)
			}
			return forwardDNSSECOutcome{rejected: true}
		}
		if log.IsDebug() {
			log.Debugf("SECURITY: forward DNSSEC validation failed for %s via %s (ede=%d, enforce=%t, cd=%t) — serving unvalidated: %v",
				question.Name, server.Address, chainRes.EDECode, server.EnforcesDNSSEC(), question.CD, chainRes.Err)
		}
		return forwardDNSSECOutcome{
			edeCode: chainRes.EDECode,
			signer:  chainRes.Signer,
			keyTag:  chainRes.KeyTag,
		}
	}
}

// processUpstreamResponse handles the response from a forwarding upstream server.
//
// RFC 8767 §4 note: the AA-bit check for stale refresh applies only to authoritative
// answers. ZJDNS in forwarding mode queries recursive resolvers (always AA=0), so the
// check is intentionally skipped — it would incorrectly reject all recursive responses.
// Returns true if the goroutine should return (result sent or handled).
func (r *Resolver) processUpstreamResponse(execCtx context.Context, queryResult *transport.Result, server *config.UpstreamServer, question Question, ecs *edns.ECSOption, resultChan chan<- QueryResult, nxdomainResult *atomic.Pointer[QueryResult], nxdomainVotes *atomic.Int32, nxdomainCh chan<- struct{}, activeConnections *atomic.Int32, cancel context.CancelCauseFunc, groupCtx context.Context, cidrFilterRefused *atomic.Bool, lastEDE *atomic.Pointer[dns.EDE], coord *fallbackCoord, dnssecFailure *atomic.Pointer[dnssecFailureCapture]) bool {
	// RFC 5452 §9.1: reject responses that do not echo the query's question.
	// The forwarding path already checks the response ID (spoofguard); the
	// question echo closes the cross-name replay variant.
	if !responseEchoesQuestion(queryResult.Response, question) {
		if log.IsDebug() {
			log.Debugf("UPSTREAM: %s question echo mismatch for %s %s", server.Address, question.Name, dns.TypeToString[question.Qtype])
		}
		pool.DefaultMessage.Put(queryResult.Response)
		return false
	}
	rcode := queryResult.Response.Rcode

	upstreamEDE := captureUpstreamEDE(lastEDE, queryResult.Response, server.Address)
	// No-cache marks: a cascaded ZJDNS marks fallback-served responses with
	// its private EDE, and our own UDP guards flag responses they could not
	// positively verify (hopguard baseline learning, capsguard unrandomized
	// retry).  Both are adopted as ordinary results but never cached — the
	// EDE keeps propagating to our own clients.
	// A cascaded ZJDNS's fallback mark adopts the result but keeps it out
	// of every cache.
	fallbackMarked := edns.IsZJDNSNoCacheEDE(upstreamEDE)
	noCacheEDE := upstreamEDE

	// RFC 10029: the configured mqtype list warms the cache with the
	// upstream's merged records and strips them from the client-facing
	// response.  Client-sent MQTYPE-Query options never reach here — the
	// server-side MQTYPE middleware merges locally.
	mqr, mqInvalid := parseMQResponse(queryResult.Response)

	switch rcode {
	case dns.RcodeSuccess:
		// Cryptographic DNSSEC validation runs BEFORE CIDR filtering and MQTYPE
		// stripping — mutating an RRset would invalidate its covering RRSIG.
		sec := r.checkForwardDNSSEC(execCtx, queryResult.Response, server, question, dnssecFailure)
		if sec.rejected {
			pool.DefaultMessage.Put(queryResult.Response)
			return false
		}

		if len(server.Match) > 0 {
			filteredAnswer, shouldRefuse := r.filterRecordsByCIDR(queryResult.Response.Answer, server.Match)
			if shouldRefuse {
				cidrFilterRefused.Store(true)
				pool.DefaultMessage.Put(queryResult.Response)
				return false
			}
			queryResult.Response.Answer = filteredAnswer
		}

		queryResult.Validated = sec.validated
		if log.IsDebug() {
			log.Debugf("UPSTREAM: DNSSEC validation result=%t for %s via %s", queryResult.Validated, question.Name, server.Address)
		}
		ecsResponse := r.edns.ParseFromDNS(queryResult.Response)

		// RFC 9824 §5.1: restore NXDOMAIN from a compact NODATA carrying the
		// NXNAME signal (under local validation, only when cryptographically
		// authenticated, mirroring the recursive path).  Compact NODATA is
		// NOERROR with an EMPTY answer section — a positive answer with an
		// authority NSEC bearing the NXNAME bit is not that shape (a broken
		// authority mixing records), and rewriting it would deny an existing
		// name and negative-cache the denial.
		resRcode := uint16(dns.RcodeSuccess)
		compactRestored := false
		if len(queryResult.Response.Answer) == 0 && dnssec.HasCompactNXNAME(queryResult.Response) && (!r.forwardDNSSECEnabled() || sec.validated) {
			if log.IsDebug() {
				log.Debugf("UPSTREAM: compact NODATA with NXNAME signal for %s via %s — restoring NXDOMAIN", question.Name, server.Address)
			}
			resRcode = dns.RcodeNameError
			compactRestored = true
		}

		// RFC 10029: bundled types never reach the client — it asked for the
		// primary type alone.  The strip uses the completed list, never
		// server.MQType, which would remove the primary records, and is not
		// gated: an answer served unvalidated, a skip-cache upstream and a
		// fallback upstream all block the cache warm below, and none of them
		// may leave the bundled records in the answer (found live: an mqtype
		// client in front of a signature-stripping upstream — EDE ≠ 0 on
		// every answer — returned AAAA records for an A question).
		stripBundled := func() {
			if len(server.MQType) > 0 && mqr != nil && !mqInvalid {
				queryResult.Response.Answer = stripMQBundled(queryResult.Response.Answer, mqr.Types)
			}
		}

		// Fallback upstreams never win the race directly: their result is
		// stashed and only adopted after the fallback timeout.  Never
		// cacheable, always marked with the ZJDNS fallback EDE.
		if server.Fallback {
			stripBundled()
			coord.stash(&QueryResult{
				Answer:             queryResult.Response.Answer,
				Authority:          queryResult.Response.Ns,
				Additional:         queryResult.Response.Extra,
				Validated:          sec.validated,
				CryptoValidated:    sec.cryptoValidated,
				DNSSECADSuppressed: sec.adSuppressed,
				DenialProof:        sec.denialProof,
				Authoritative:      queryResult.Response.Authoritative,
				Cacheable:          false,
				ECS:                ecsResponse,
				Server:             server.Address,
				UpstreamEDE:        fallbackMarkEDE(),
				DNSSECEDE:          sec.edeCode,
				DNSSECEDEText:      dnssecFailureText(sec.edeCode),
				DNSSECSigner:       sec.signer,
				DNSSECKeyTag:       sec.keyTag,
				Truncated:          queryResult.Response.Truncated,
				Rcode:              resRcode,
				CompactRestored:    compactRestored,
			})
			pool.DefaultMessage.Put(queryResult.Response)
			return true
		}

		// The cache warm is the gated half: bogus and fallback-marked
		// responses, a skip-cache upstream and a cache-less resolver warm
		// nothing (warmFromMQResponse re-checks the EDE gate).
		if len(server.MQType) > 0 && mqr != nil && !mqInvalid && !server.SkipCache && !fallbackMarked {
			r.warmFromMQResponse(queryResult.Response, question.Name, question.Qclass, mqr, ecs, ecsResponse, sec.validated, sec.edeCode, sec.adSuppressed)
		}
		stripBundled()

		res := QueryResult{
			Answer:             queryResult.Response.Answer,
			Authority:          queryResult.Response.Ns,
			Additional:         queryResult.Response.Extra,
			Validated:          sec.validated,
			CryptoValidated:    sec.cryptoValidated,
			DNSSECADSuppressed: sec.adSuppressed,
			DenialProof:        sec.denialProof,
			Authoritative:      queryResult.Response.Authoritative,
			Cacheable:          !server.SkipCache && !fallbackMarked,
			ECS:                ecsResponse,
			Server:             server.Address,
			UpstreamEDE:        noCacheEDE,
			DNSSECEDE:          sec.edeCode,
			DNSSECEDEText:      dnssecFailureText(sec.edeCode),
			DNSSECSigner:       sec.signer,
			DNSSECKeyTag:       sec.keyTag,
			Truncated:          queryResult.Response.Truncated,
			Rcode:              resRcode,
			CompactRestored:    compactRestored,
		}
		select {
		case resultChan <- res:
			remaining := activeConnections.Load() - 1
			if remaining > 0 {
				if log.IsDebug() {
					log.Debugf("UPSTREAM: first win achieved, terminating %d remaining connections", remaining)
				}
			}
			cancel(errors.New("successful result"))
			// A fallback may have been adopted while this result was in
			// flight — fill the cache directly instead of racing for a
			// client the wait loop already answered.
			coord.maybeBackfill(func() { r.fillCacheFromResult(coord, &res) })
			pool.DefaultMessage.Put(queryResult.Response)
			return true
		case <-groupCtx.Done():
			pool.DefaultMessage.Put(queryResult.Response)
			return true
		}
	case dns.RcodeNameError:
		sec := r.checkForwardDNSSEC(execCtx, queryResult.Response, server, question, dnssecFailure)
		if sec.rejected {
			pool.DefaultMessage.Put(queryResult.Response)
			return false
		}
		// Fallback NXDOMAIN is stashed like a fallback NOERROR — adopted
		// only after the timeout, never cached, and it must not arm the
		// NXDOMAIN deferral window (that machinery is primary-only).
		if server.Fallback {
			coord.stash(&QueryResult{
				Answer:             queryResult.Response.Answer,
				Authority:          queryResult.Response.Ns,
				Additional:         queryResult.Response.Extra,
				Validated:          sec.validated,
				CryptoValidated:    sec.cryptoValidated,
				DNSSECADSuppressed: sec.adSuppressed,
				DenialProof:        sec.denialProof,
				Authoritative:      queryResult.Response.Authoritative,
				Cacheable:          false,
				Rcode:              dns.RcodeNameError,
				ECS:                r.edns.ParseFromDNS(queryResult.Response),
				Server:             server.Address,
				UpstreamEDE:        fallbackMarkEDE(),
				Truncated:          queryResult.Response.Truncated,
				DNSSECEDE:          sec.edeCode,
				DNSSECEDEText:      dnssecFailureText(sec.edeCode),
				DNSSECSigner:       sec.signer,
				DNSSECKeyTag:       sec.keyTag,
			})
			pool.DefaultMessage.Put(queryResult.Response)
			return true
		}
		nxRes := QueryResult{
			Answer:             queryResult.Response.Answer,
			Authority:          queryResult.Response.Ns,
			Additional:         queryResult.Response.Extra,
			Validated:          sec.validated,
			CryptoValidated:    sec.cryptoValidated,
			DNSSECADSuppressed: sec.adSuppressed,
			DenialProof:        sec.denialProof,
			Authoritative:      queryResult.Response.Authoritative,
			Cacheable:          !server.SkipCache && !fallbackMarked,
			Rcode:              dns.RcodeNameError,
			ECS:                r.edns.ParseFromDNS(queryResult.Response),
			Server:             server.Address,
			UpstreamEDE:        noCacheEDE,
			Truncated:          queryResult.Response.Truncated,
			DNSSECEDE:          sec.edeCode,
			DNSSECEDEText:      dnssecFailureText(sec.edeCode),
			DNSSECSigner:       sec.signer,
			DNSSECKeyTag:       sec.keyTag,
		}
		// Every vote wakes the wait loop: the first arms the deferral window,
		// a corroborating vote (DefaultNXDOMAINCorroborationVotes) serves the
		// collected NXDOMAIN without burning the rest of the window.  The
		// increment precedes the signal so a woken loop reads the updated
		// count (channel send/receive gives the happens-before edge).
		first := nxdomainResult.CompareAndSwap(nil, &nxRes)
		nxdomainVotes.Add(1)
		select {
		case nxdomainCh <- struct{}{}:
		default:
		}
		if first {
			// A fallback may have been adopted between this CAS and now —
			// fill the negative cache directly (mirrors the NOERROR path).
			coord.maybeBackfill(func() { r.fillCacheFromResult(coord, &nxRes) })
		}
		pool.DefaultMessage.Put(queryResult.Response)
	default:
		pool.DefaultMessage.Put(queryResult.Response)
	}
	return false
}

// handleRecursiveQuery dispatches a single query to the built-in recursive
// resolver with CIDR filtering. Returns true if a successful result was sent.
// dnssecFailure captures the RFC 6840 §3.1 validation-failure identity of a
// failed walk for the all-failed result path (failed recursive results are
// otherwise dropped — Resolver.Query would record a plain, unattributed
// failure and a wrong-context short-circuit could penalize an unrelated
// zone/key).
func (r *Resolver) handleRecursiveQuery(recursiveParentCtx context.Context, server *config.UpstreamServer, question Question, ecs *edns.ECSOption, resultChan chan<- QueryResult, cancel context.CancelCauseFunc, cidrFilterRefused *atomic.Bool, coord *fallbackCoord, dnssecFailure *atomic.Pointer[dnssecFailureCapture]) bool {
	recursiveCtx, recursiveCancel := context.WithTimeout(recursiveParentCtx, config.DefaultRecursiveResolveTimeout)
	defer recursiveCancel()

	qr := r.cname.resolve(recursiveCtx, question, ecs)
	// Cacheable already carries the no-cache verdicts the walk derived
	// (fallback EDE 65280, bogus levels) — only AND the user's skip-cache
	// preference in, never reset it.
	qr.Cacheable = qr.Cacheable && !server.SkipCache
	if qr.Err != nil {
		if qr.DNSSECEDE != 0 && qr.DNSSECSigner != "" {
			dnssecFailure.Store(&dnssecFailureCapture{ede: qr.DNSSECEDE, signer: qr.DNSSECSigner, keyTag: qr.DNSSECKeyTag})
		}
		return false
	}
	// Fully empty response (no Answer AND no Authority): nothing to serve as
	// a first-win.  Unreachable in practice — the walk's worker classification
	// already fails an empty NOERROR before it reaches a QueryResult ("no
	// successful response") — kept as the belt-and-suspenders drop so a
	// future walk change cannot surface an empty result as a win.
	if len(qr.Answer) == 0 && len(qr.Authority) == 0 {
		return false
	}

	if len(server.Match) > 0 {
		filteredAnswer, shouldRefuse := r.filterRecordsByCIDR(qr.Answer, server.Match)
		if shouldRefuse {
			cidrFilterRefused.Store(true)
			return false
		}
		qr.Answer = filteredAnswer
	}

	// Recursive fallback upstreams follow the same delayed-adoption rule as
	// forwarding fallbacks: stash, never cache, mark with the fallback EDE.
	if server.Fallback {
		qr.Cacheable = false
		qr.UpstreamEDE = fallbackMarkEDE()
		coord.stash(&qr)
		return true
	}

	select {
	case resultChan <- qr:
		cancel(errors.New("successful result"))
		return true
	case <-recursiveCtx.Done():
		return true
	}
}
