// The chain walk applied to denials of existence (chain_denial.go).

package dnssec

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

func TestValidateResponse_WildcardExpansionProof(t *testing.T) {
	env := newChainTestEnv(t)
	// Expanded from *.child. (Labels=1) to a.child. (2 labels).
	wcAnswer := env.child.signedWildcardA(t, "*.child.", "a.child.", "192.0.2.10")

	// Without authority closest-encloser proof: MUST be rejected (RFC 4035 §5.3.4).
	resMissing := env.cv.ValidateResponse(context.Background(), makeResponse("a.child.", dns.TypeA, dns.RcodeSuccess, wcAnswer, nil), "u1", env.lookup)
	if resMissing.Status != ChainBogus || !errors.Is(resMissing.Err, ErrWildcardUnproven) {
		t.Fatalf("unproven wildcard: status=%d err=%v, want ChainBogus/ErrWildcardUnproven", resMissing.Status, resMissing.Err)
	}
	if resMissing.EDECode != dns.ExtendedErrorNSECMissing {
		t.Errorf("unproven wildcard EDE = %d, want NSECMissing (%d)", resMissing.EDECode, dns.ExtendedErrorNSECMissing)
	}

	// Recursive IsResponseValid shares the same wildcard expansion proof guard.
	if v, _, _, err := env.cv.IsResponseValid(makeResponse("a.child.", dns.TypeA, dns.RcodeSuccess, wcAnswer, nil), []*dns.DNSKEY{env.child.zsk}); v || !errors.Is(err, ErrWildcardUnproven) {
		t.Fatalf("IsResponseValid unproven wildcard: valid=%t err=%v, want false/ErrWildcardUnproven", v, err)
	}

	// With signed NSEC covering "a.child." whose closest encloser is "child.": MUST pass.
	ns := env.child.signedNSEC(t, "*.child.", "z.child.", dns.TypeA, dns.TypeRRSIG, dns.TypeNSEC)
	resOK := env.cv.ValidateResponse(context.Background(), makeResponse("a.child.", dns.TypeA, dns.RcodeSuccess, env.child.signedWildcardA(t, "*.child.", "a.child.", "192.0.2.10"), ns), "u1", env.lookup)
	if resOK.Status != ChainSecure || resOK.ADSuppressed {
		t.Fatalf("proven NSEC wildcard: status=%d adSuppressed=%t err=%v, want ChainSecure/false", resOK.Status, resOK.ADSuppressed, resOK.Err)
	}
	if v, sup, _, err := env.cv.IsResponseValid(makeResponse("a.child.", dns.TypeA, dns.RcodeSuccess, env.child.signedWildcardA(t, "*.child.", "a.child.", "192.0.2.10"), ns), []*dns.DNSKEY{env.child.zsk}); !v || sup || err != nil {
		t.Fatalf("IsResponseValid proven NSEC wildcard: valid=%t sup=%t err=%v, want true/false/nil", v, sup, err)
	}

	// NSEC3 Opt-Out covering next-closer suppresses AD (RFC 5155 §9.2).
	hChild := strings.ToLower(dnsutil.NSEC3Name("child.", "", 0))
	ns3OptOut := env.child.signedNSEC3(t, "child.", hChild, nsec3OptOutFlag, dns.TypeNS, dns.TypeSOA, dns.TypeRRSIG, dns.TypeNSEC3)
	resOpt := env.cv.ValidateResponse(context.Background(), makeResponse("a.child.", dns.TypeA, dns.RcodeSuccess, env.child.signedWildcardA(t, "*.child.", "a.child.", "192.0.2.10"), ns3OptOut), "u1", env.lookup)
	if resOpt.Status != ChainSecure || !resOpt.ADSuppressed {
		t.Fatalf("NSEC3 Opt-Out wildcard: status=%d adSuppressed=%t err=%v, want ChainSecure/ADSuppressed=true", resOpt.Status, resOpt.ADSuppressed, resOpt.Err)
	}
}

func TestValidateResponse_DenialsAndENT(t *testing.T) {
	env := newChainTestEnv(t)

	// 1. NSEC Empty Non-Terminal NODATA: NSEC(child. -> a.b.child.) proves b.child. is ENT.
	entNS := env.child.signedNSEC(t, "child.", "a.b.child.", dns.TypeNS, dns.TypeSOA, dns.TypeRRSIG, dns.TypeNSEC)
	resENT := env.cv.ValidateResponse(context.Background(), makeResponse("b.child.", dns.TypeA, dns.RcodeSuccess, nil, entNS), "u1", env.lookup)
	if resENT.Status != ChainSecure {
		t.Fatalf("NSEC ENT NODATA: status=%d err=%v, want ChainSecure", resENT.Status, resENT.Err)
	}

	// 2. Same NSEC must NOT validate NXDOMAIN for ENT b.child.!
	resENTNX := env.cv.ValidateResponse(context.Background(), makeResponse("b.child.", dns.TypeA, dns.RcodeNameError, nil, entNS), "u1", env.lookup)
	if resENTNX.Status != ChainBogus {
		t.Fatalf("NSEC ENT as NXDOMAIN: status=%d, want ChainBogus", resENTNX.Status)
	}

	// 3. NSEC NXDOMAIN wrap-around closest encloser: NSEC(a.child. -> child.) covers x.a.child.
	// Closest encloser is a.child., NOT child. — requires covering *.a.child. too!
	wrapOnly := env.child.signedNSEC(t, "a.child.", "child.", dns.TypeA, dns.TypeRRSIG, dns.TypeNSEC)
	// Interval (a.child., child.) covers both x.a.child. and *.a.child. in canonical order:
	// a.child. < *.a.child. < x.a.child. < (wrap) child.
	resWrap := env.cv.ValidateResponse(context.Background(), makeResponse("x.a.child.", dns.TypeA, dns.RcodeNameError, nil, wrapOnly), "u1", env.lookup)
	if resWrap.Status != ChainSecure {
		t.Fatalf("NSEC wrap-around NXDOMAIN: status=%d err=%v, want ChainSecure", resWrap.Status, resWrap.Err)
	}

	// 4. Bare empty DS without NSEC/NSEC3 denial must be Bogus (RFC 4035 §5.2).
	env.answers[rrsetKey{"bare.", dns.TypeDS}] = nil
	bareA := &dns.A{Hdr: dns.Header{Name: "www.bare.", Class: dns.ClassINET, TTL: 300}, Addr: netip.MustParseAddr("192.0.2.8")}
	resBare := env.cv.ValidateResponse(context.Background(), makeResponse("www.bare.", dns.TypeA, dns.RcodeSuccess, []dns.RR{bareA}, nil), "u1", env.lookup)
	if resBare.Status != ChainBogus {
		t.Fatalf("unproven empty DS: status=%d, want ChainBogus", resBare.Status)
	}

	// 5. Bailiwick check: other. cannot sign records in child.
	outOfBailiwick := env.other.signedA(t, "www.child.", "192.0.2.77")
	resBail := env.cv.ValidateResponse(context.Background(), makeResponse("www.child.", dns.TypeA, dns.RcodeSuccess, outOfBailiwick, nil), "u1", env.lookup)
	if resBail.Status != ChainBogus || !errors.Is(resBail.Err, ErrSignerOutOfBailiwick) {
		t.Fatalf("out-of-bailiwick signer: status=%d err=%v, want ChainBogus/ErrSignerOutOfBailiwick", resBail.Status, resBail.Err)
	}

	// 6. Truncated response must fail validation.
	truncResp := makeResponse("www.child.", dns.TypeA, dns.RcodeSuccess, env.child.signedA(t, "www.child.", "192.0.2.1"), nil)
	truncResp.Truncated = true
	resTrunc := env.cv.ValidateResponse(context.Background(), truncResp, "u1", env.lookup)
	if resTrunc.Status != ChainBogus {
		t.Fatalf("truncated response: status=%d, want ChainBogus", resTrunc.Status)
	}
}

// TestValidateResponse_ApexNSECProvesDSNODATA is the A11-2 red test: an
// apex NSEC (SOA set) whose bitmap lacks DS is a fully valid "no DS at this
// signed zone apex" proof — RFC 6840 §4.1 restricts only ancestor-delegation
// NSECs (NS set, SOA clear).  A same-server parent+child answering DS for
// its own apex from the child-zone copy produces exactly this shape; the
// old apex rejection filtered the proof out and the denial fell through to
// a bogus verdict (EDE 12, SERVFAIL under dnssec_enforce).
func TestValidateResponse_ApexNSECProvesDSNODATA(t *testing.T) {
	env := newChainTestEnv(t)
	nsec := env.child.signedNSEC(t, "child.", "zzz.child.",
		dns.TypeNS, dns.TypeSOA, dns.TypeA, dns.TypeRRSIG, dns.TypeNSEC, dns.TypeDNSKEY)
	res := env.cv.ValidateResponse(context.Background(), makeResponse("child.", dns.TypeDS, dns.RcodeSuccess, nil, nsec), "u1", env.lookup)
	if res.Status != ChainSecure {
		t.Fatalf("DS NODATA at a signed apex: status=%d err=%v, want ChainSecure", res.Status, res.Err)
	}
}

// TestValidateResponse_InsecureDelegationDSNODATA pins the RFC 6840 §4.1 DS
// exception on the chain side: a DS query for an insecure delegation is
// proven by the delegation NSEC AT the qname (NS set, no SOA, no DS),
// signed by the parent zone.  The walk-side matcher (nsecProvesNODATA)
// accepts exactly this shape; the chain-side prefilter (bitmapCanDeny)
// dropped owner==qname delegation records before the matcher saw them, so
// the denial fell through to the DS lookup and a ChainInsecure verdict
// where the walk side validates (RFC 4035 §5.2 — an authenticated no-DS
// NODATA is a secure proof).
func TestValidateResponse_InsecureDelegationDSNODATA(t *testing.T) {
	env := newChainTestEnv(t)
	nsec := env.child.signedNSEC(t, "insecure.child.", "zzz.insecure.child.",
		dns.TypeNS, dns.TypeRRSIG, dns.TypeNSEC)
	res := env.cv.ValidateResponse(context.Background(), makeResponse("insecure.child.", dns.TypeDS, dns.RcodeSuccess, nil, nsec), "u1", env.lookup)
	if res.Status != ChainSecure {
		t.Fatalf("insecure-delegation DS NODATA: status=%d err=%v, want ChainSecure", res.Status, res.Err)
	}
}
