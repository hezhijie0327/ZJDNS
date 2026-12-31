// Root-domain query branch (recursive.go): the denial semantics every
// sibling return path carries.
package resolver

import (
	"context"
	"testing"
	"zjdns/cache"
	"zjdns/config"
	"zjdns/internal/log"
	"zjdns/server/transport"

	"codeberg.org/miekg/dns"
	zdnsutil "zjdns/internal/dnsutil"
)

// TestRootBranchNODATAGetsDenialValidation pins the root branch's NODATA
// asymmetry: the main loop's validateNODATAWithNSEC never ran for a
// root-name query — the signed root denial served unvalidated with no
// RFC 8198 aggressive-cache proof, unlike the same answer for any deeper
// name.
func TestRootBranchNODATAGetsDenialValidation(t *testing.T) {
	rr := newTestRecursive()
	setTestBuildMsg(rr)
	crypto := rr.resolver.validator.Crypto
	ksk, priv := genTestKey(".", dns.FlagSEP|dns.FlagZONE)
	crypto.SetRootKeys([]*dns.DNSKEY{ksk})

	rootAddr := "10.0.0.99:53"
	keySig := signRRset([]dns.RR{ksk}, ".", priv, ksk.KeyTag())
	soa := &dns.SOA{
		Hdr:    dns.Header{Name: ".", Class: dns.ClassINET, TTL: 300},
		Ns:     "a.root-servers.net.",
		Mbox:   "nstld.verisign-grs.com.",
		Minttl: 3600,
	}
	// NSEC at the root apex denying MX (the bitmap carries SOA/NS but not
	// MX) — the nsecProvesNODATA shape.
	nsec := &dns.NSEC{
		Hdr:        dns.Header{Name: ".", Class: dns.ClassINET, TTL: 300},
		NextDomain: "aaa.",
		TypeBitMap: []uint16{dns.TypeNS, dns.TypeSOA, dns.TypeRRSIG, dns.TypeDNSKEY}, // ascending type order — the packer rejects out-of-order bitmaps
	}
	soaSig := signRRset([]dns.RR{soa}, ".", priv, ksk.KeyTag())
	nsecSig := signRRset([]dns.RR{nsec}, ".", priv, ksk.KeyTag())

	rr.resolver.queryClient = &fakeNSClient{handlers: map[string]nsScriptHandler{
		rootAddr: func(_ context.Context, msg *dns.Msg) *transport.Result {
			resp := zdnsutil.SetReply(new(dns.Msg), msg)
			resp.Authoritative = true
			if len(msg.Question) == 1 {
				switch dns.RRToType(msg.Question[0]) {
				case dns.TypeDNSKEY:
					resp.Answer = []dns.RR{ksk, keySig}
				default: // the MX query itself — NODATA + signed denial
					resp.Ns = []dns.RR{soa, soaSig, nsec, nsecSig}
				}
			}
			return &transport.Result{Response: resp}
		},
	}}

	// Root cache primed with the mock address: lookupRootServers runs before
	// the root branch on every walk (see newRefreshTestRecursive).
	store := cache.New(config.LimitSettings{}, config.LimitSettings{}, nil, nil)
	t.Cleanup(func() { _ = store.Close() })
	rr.cache = store
	rr.rootCache = []string{rootAddr}
	rr.rootCacheTime = log.NowUnix()

	qr := rr.resolve(context.Background(), Question{Name: ".", Qtype: dns.TypeMX, Qclass: dns.ClassINET}, nil, 0, false, false)
	t.Logf("debug: qr=%+v", qr)
	if qr.Err != nil {
		t.Fatalf("root MX walk failed: %v", qr.Err)
	}
	if !qr.Validated {
		t.Fatal("signed root NODATA served unvalidated — the root branch skips the denial validation every deeper name gets")
	}
	if len(qr.DenialProof) == 0 {
		t.Fatal("validated root denial carries no RFC 8198 proof — the aggressive-negative index never sees root NODATA")
	}
}
