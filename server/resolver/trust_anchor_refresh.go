package resolver

import (
	"context"
	"time"
	"zjdns/config"
	"zjdns/internal/log"

	"codeberg.org/miekg/dns"
)

// RefreshRootAnchors implements the RFC 5011 §2.3 active refresh pull: the
// server task calls it when the tracker's queryInterval deadline passes, and
// a root DNSKEY query rides the normal resolution pipeline — the recursive
// walk's and the forward validation's root-DNSKEY hooks feed the managed
// anchor store as a side effect.  When the query fails or validation did not
// feed the tracker (no RRSIGs, cache hit), the §2.3 failure-retry cadence is
// booked so the periodic check cannot hot-loop.
func (r *Resolver) RefreshRootAnchors(ctx context.Context) {
	crypto := r.validator.Crypto
	if crypto == nil || !crypto.AnchorRefreshDue() {
		return
	}
	qctx, cancel := context.WithTimeout(ctx, config.DefaultAnchorQueryTimeout)
	defer cancel()
	started := time.Now()
	res := r.Query(qctx, Question{Name: ".", Qtype: dns.TypeDNSKEY, Qclass: dns.ClassINET}, nil)
	if res == nil || res.Rcode != dns.RcodeSuccess || len(res.Answer) == 0 {
		crypto.AnchorRefreshFailed()
		if log.IsDebug() {
			rcode, answers := uint16(0), 0 //nolint:gosec // G115: rcode is a protocol uint16
			if res != nil {
				rcode, answers = res.Rcode, len(res.Answer)
			}
			log.Debugf("SECURITY: trust anchor refresh query failed (rcode=%s, answers=%d) — retry scheduled (RFC 5011 §2.3)", dns.RcodeToString[rcode], answers)
		}
		return
	}
	if crypto.AnchorRefreshDue() {
		crypto.AnchorRefreshFailed()
		if log.IsDebug() {
			log.Debugf("SECURITY: trust anchor refresh completed without feeding the tracker — retry scheduled (RFC 5011 §2.3)")
		}
		return
	}
	if log.IsDebug() {
		log.Debugf("SECURITY: trust anchor active refresh completed in %s (RFC 5011 §2.3)", time.Since(started).Round(time.Millisecond))
	}
}
