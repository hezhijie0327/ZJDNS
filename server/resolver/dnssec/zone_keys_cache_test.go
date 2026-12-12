package dnssec

import (
	"testing"
	"zjdns/cache"
	"zjdns/config"

	"codeberg.org/miekg/dns"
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
