package resolver

import (
	"slices"
	"testing"
	"zjdns/cache"
	"zjdns/config"
	"zjdns/internal/lrumap"

	"codeberg.org/miekg/dns"
)

// TestSortAddrsByLatency pins the ranking source: addresses order by the
// cache's smoothed probe LATENCY (fastest first, unprobed last).  Sorting by
// LatencyLastProbe instead — the probe TIMESTAMP — was the pre-fix bug: the
// walk ranked root/NS addresses by probe recency, never by latency.
func TestSortAddrsByLatency(t *testing.T) {
	store := cache.New(config.LimitSettings{}, config.LimitSettings{}, nil, nil)
	store.UpdateLatencyBatch(map[string]int{
		"192.0.2.10": 5,   // fast
		"192.0.2.20": 200, // slow
		"192.0.2.30": 100, // mid
		// 192.0.2.40 never probed
	})
	r := &Recursive{cache: store}

	got := r.sortAddrsByLatency([]string{
		"192.0.2.20:53", // slow — must not lead
		"192.0.2.40:53", // unprobed — must trail
		"192.0.2.10:53", // fast — must lead
		"192.0.2.30:53", // mid
	})

	want := []string{"192.0.2.10:53", "192.0.2.30:53", "192.0.2.20:53", "192.0.2.40:53"}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("sorted[%d] = %s, want %s (full order %v)", i, got[i], want[i], got)
		}
	}
}

// TestLookupNSAddrsFromCache_SingleFamily pins the address-family contract:
// a single-family host receives only the addresses it can reach, on both the
// cold read and the memoized one — a name cached with the other family alone
// reads as a miss so the caller resolves the usable family instead of losing
// every address at the query-time filter.
func TestLookupNSAddrsFromCache_SingleFamily(t *testing.T) {
	const nsName = "ns1.example.com."
	cases := []struct {
		family string
		want   []string
	}{
		{family: "dual", want: []string{"192.0.2.1:53", "[2001:db8::1]:53"}},
		{family: "ipv4", want: []string{"192.0.2.1:53"}},
		{family: "ipv6", want: []string{"[2001:db8::1]:53"}},
		{family: "", want: []string{"192.0.2.1:53", "[2001:db8::1]:53"}}, // unset = dual
	}
	for _, c := range cases {
		t.Run(c.family, func(t *testing.T) {
			store := cache.New(config.LimitSettings{}, config.LimitSettings{}, nil, nil)
			store.Set(nsName, dns.TypeA, dns.ClassINET, nil, []dns.RR{aRec(nsName, "192.0.2.1")}, nil, nil, false, 0)
			store.Set(nsName, dns.TypeAAAA, dns.ClassINET, nil, []dns.RR{aaaaRec(nsName, "2001:db8::1")}, nil, nil, false, 0)
			r := &Recursive{
				cache:         store,
				addressFamily: c.family,
				nsAddrFmt:     lrumap.New[string, *nsAddrFmtEntry](config.DefaultNSAddrFmtCacheSize),
			}

			for range 2 { // second pass serves the memo
				if got := r.lookupNSAddrsFromCache(nsName, nil); !slices.Equal(got, c.want) {
					t.Fatalf("lookupNSAddrsFromCache = %v, want %v", got, c.want)
				}
			}
		})
	}
}

// TestLookupNSAddrsFromCache_SingleFamilyOtherFamilyOnly: a name cached with
// only the unreachable family is a miss on a single-family host.
func TestLookupNSAddrsFromCache_SingleFamilyOtherFamilyOnly(t *testing.T) {
	const nsName = "ns6.example.com."
	store := cache.New(config.LimitSettings{}, config.LimitSettings{}, nil, nil)
	store.Set(nsName, dns.TypeAAAA, dns.ClassINET, nil, []dns.RR{aaaaRec(nsName, "2001:db8::6")}, nil, nil, false, 0)
	r := &Recursive{cache: store, addressFamily: "ipv4"}

	if got := r.lookupNSAddrsFromCache(nsName, nil); len(got) != 0 {
		t.Fatalf("AAAA-only entry on an IPv4-only host = %v, want a miss", got)
	}
}

func TestUsableNSFamily(t *testing.T) {
	cases := []struct {
		qtype  uint16
		family string
		want   bool
	}{
		{dns.TypeA, "ipv4", true},
		{dns.TypeAAAA, "ipv4", false},
		{dns.TypeA, "ipv6", false},
		{dns.TypeAAAA, "ipv6", true},
		{dns.TypeA, "dual", true},
		{dns.TypeAAAA, "dual", true},
		{dns.TypeAAAA, "", true},
	}
	for _, c := range cases {
		if got := usableNSFamily(c.qtype, c.family); got != c.want {
			t.Errorf("usableNSFamily(%d, %q) = %v, want %v", c.qtype, c.family, got, c.want)
		}
	}
}
