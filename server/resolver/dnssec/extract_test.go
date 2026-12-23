package dnssec

import (
	"testing"
	"time"
	"zjdns/cache"
	"zjdns/config"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// TestCacheZoneKeys_StoresCoveringRRSIG pins the key memo's placement and
// shape: it must live under the internal TYPE65534 namespace — never under
// the client-visible (zone, DNSKEY) key, where a DO=1 client (or a chained
// forward engine) would receive a bare key set with no RRSIG to verify —
// and it carries the RRSIG that authenticated the keys.
func TestCacheZoneKeys_StoresCoveringRRSIG(t *testing.T) {
	store := cache.New(config.LimitSettings{}, config.LimitSettings{}, nil, nil)
	t.Cleanup(func() { _ = store.Close() })
	cv := NewCryptoValidator(store)

	zone := "keys.example."
	key, priv := genTestKey(zone, 257)
	sig := signRRset([]dns.RR{key}, zone, priv, key.KeyTag(), key.Algorithm)
	cv.CacheZoneKeys(zone, []*dns.DNSKEY{key}, []*dns.RRSIG{sig})

	if _, found, _ := store.Get(zone, dns.TypeDNSKEY, dns.ClassINET, nil); found {
		t.Error("internal key memo is stored under the client-visible (zone, DNSKEY) key — a DO=1 client can be served a bare key set")
	}
	entry, found, expired := store.Get(zone, cacheTypeZoneKeys, dns.ClassINET, nil)
	if !found || expired {
		t.Fatalf("internal key memo missing: found=%t expired=%t", found, expired)
	}
	defer entry.ReleaseOffsets()
	if err := entry.Unpack(); err != nil {
		t.Fatalf("unpack DNSKEY entry: %v", err)
	}
	if got := len(FindDNSKEYs(entry.Answer)); got != 1 {
		t.Fatalf("cached entry carries %d keys, want 1", got)
	}
	if sigs := FindRRSIGs(CollectRRSIGs(entry.Answer), zone, dns.TypeDNSKEY); len(sigs) == 0 {
		t.Error("cached DNSKEY entry has no RRSIG — a DO=1 client or chained validator receives an unverifiable key set")
	}
	if len(cv.ZoneKeys(zone)) != 1 {
		t.Error("ZoneKeys no longer reads the stored key set")
	}
}

func TestFindDS(t *testing.T) {
	ds := &dns.DS{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET}}
	rrs := []dns.RR{ds, &dns.A{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET}}}
	if len(FindDS(rrs)) != 1 {
		t.Error("should find DS record")
	}
}

func TestFindNSEC3(t *testing.T) {
	nsec3 := &dns.NSEC3{Hdr: dns.Header{Name: "abc.a.com.", Class: dns.ClassINET}}
	rrs := []dns.RR{nsec3}
	if len(findNSEC3(rrs)) != 1 {
		t.Error("should find NSEC3 record")
	}
}

// TestZoneKeysMemoHit verifies the unpacked-key memo: the second ZoneKeys
// call within the TTL returns the SAME key set without re-Unpacking the raw
// cache entry (pointer identity proves the memo path), and the memo is
// invalidated once the TTL elapses.
func TestZoneKeysMemoHit(t *testing.T) {
	store := cache.New(config.LimitSettings{}, config.LimitSettings{}, nil, nil)
	defer func() { _ = store.Close() }()
	cv := NewCryptoValidator(store)

	zone := "memo.example."
	ksk := &dns.DNSKEY{
		Hdr:       dns.Header{Name: zone, Class: dns.ClassINET, TTL: 300},
		Flags:     257,
		Algorithm: dns.ECDSAP256SHA256,
		PublicKey: "aGVsbG8=",
	}
	cv.CacheZoneKeys(zone, []*dns.DNSKEY{ksk}, nil)

	first := cv.ZoneKeys(zone)
	if len(first) != 1 {
		t.Fatalf("first ZoneKeys = %d keys, want 1", len(first))
	}
	second := cv.ZoneKeys(zone)
	if len(second) != 1 {
		t.Fatalf("second ZoneKeys = %d keys, want 1", len(second))
	}
	// Memo hit: the same *DNSKEY pointer, not a fresh unpack.
	if first[0] != second[0] {
		t.Fatal("second ZoneKeys unpacked a fresh key set — memo miss")
	}

	// Expired memo falls back to the raw cache (still valid → same answer).
	e, _ := cv.zoneKeyMemo.Get(dnsutil.Canonical(zone))
	e.expiry = 1 // long past
	cv.zoneKeyMemo.Set(dnsutil.Canonical(zone), e)
	if third := cv.ZoneKeys(zone); len(third) != 1 {
		t.Fatalf("post-expiry ZoneKeys = %d keys, want 1", len(third))
	}
}

// TestSigValidityCap_OrigTTLZeroCaps is the A11-6 red test: Original TTL 0 is
// a legal value (RFC 4035 §5.3.3 lists it among the TTL minima), not an
// unset marker — a zero-OrigTTL signature must cap the stored TTL to 0.
func TestSigValidityCap_OrigTTLZeroCaps(t *testing.T) {
	future := uint32(time.Now().Add(24 * time.Hour).Unix()) //nolint:gosec // G115: DNSSEC timestamp — protocol-bounded uint32
	got := SigValidityCap([]*dns.RRSIG{{Expiration: future, OrigTTL: 0}})
	if got != 0 {
		t.Fatalf("SigValidityCap with OrigTTL=0 = %d, want 0", got)
	}
}
