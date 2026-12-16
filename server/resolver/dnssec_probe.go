package resolver

import (
	"context"
	"zjdns/config"
	"zjdns/internal/log"
	"zjdns/internal/pool"
	"zjdns/server/resolver/dnssec"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// ProbeDNSSECUpstreams checks every dnssec_enforce forwarding upstream for
// DNSSEC-record stripping: it asks for the root DNSKEY with DO=1 in the
// same CD=0 mode as an ordinary client query (a stripping forwarder is
// exactly the one whose plain answers arrive without signatures) and
// reports the addresses whose NOERROR answer carries no covering RRSIG.  An upstream
// that strips DNSSEC records can never satisfy local validation, so every
// signed name would fail closed with a DNSSEC EDE (10 at a zone apex, 12
// below it) — the startup warning names the configuration problem before
// the first query.
//
// Transport errors and non-NOERROR rcodes are inconclusive and never
// reported: only an answer that positively lacks the signature counts.
func (r *Resolver) ProbeDNSSECUpstreams(ctx context.Context) []string {
	if r == nil || r.upstream == nil || r.queryClient == nil {
		return nil
	}
	var stripping []string
	for _, server := range r.upstream.list() {
		if server == nil || !server.EnforcesDNSSEC() || server.Protocol == config.ProtoRecursive {
			continue
		}
		if log.IsDebug() {
			log.Debugf("UPSTREAM: DNSSEC capability probe via %s for %s", server.Protocol, server.Address)
		}
		if !r.upstreamPreservesDNSSEC(ctx, server) {
			stripping = append(stripping, server.Address)
		}
	}
	return stripping
}

// upstreamPreservesDNSSEC sends the probe and reports whether the answer
// carries the root DNSKEY's RRSIG.  Inconclusive results report true — no
// warning without evidence.
func (r *Resolver) upstreamPreservesDNSSEC(ctx context.Context, server *config.UpstreamServer) bool {
	probeCtx, cancel := context.WithTimeout(ctx, config.DefaultDNSQueryTimeout)
	defer cancel()
	q := pool.DefaultMessage.Get()
	defer pool.DefaultMessage.Put(q)
	dnsutil.SetQuestion(q, ".", dns.TypeDNSKEY)
	q.RecursionDesired = true
	q.Security = true // DO=1
	q.UDPSize = pool.UDPBufferSize
	res := r.queryClient.ExecuteQuery(probeCtx, q, server)
	if res == nil || res.Error != nil || res.Response == nil {
		return true
	}
	defer pool.DefaultMessage.Put(res.Response)
	if res.Response.Rcode != dns.RcodeSuccess {
		return true
	}
	return len(dnssec.FindRRSIGs(dnssec.CollectRRSIGs(res.Response.Answer), ".", dns.TypeDNSKEY)) > 0
}
