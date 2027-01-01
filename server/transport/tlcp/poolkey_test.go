package tlcp

import (
	"testing"
	"zjdns/config"
)

// TestPoolKeyZeroAlloc pins the per-upstream key cache: the TLCP/DTLCP pool
// lookups keyed on a string every query rebuilt (address, server name,
// verification policy, proxy — tlcpPoolKey).  The identity tuple is
// immutable per upstream pointer, so the lookup must be allocation-free
// (the same pin the tls package carries for its DoT/DoQ/DTLS keys).
func TestPoolKeyZeroAlloc(t *testing.T) {
	c := New(nil, 0)
	t.Cleanup(c.Close)
	server := &config.UpstreamServer{
		Address:    "dns.example.com:853",
		ServerName: "dns.example.com",
	}
	k1 := c.poolKeyFor(server)
	if allocs := testing.AllocsPerRun(100, func() {
		_ = c.poolKeyFor(server)
	}); allocs != 0 {
		t.Fatalf("poolKeyFor allocated %.0f times per run — the key must be built once per upstream", allocs)
	}
	if k2 := c.poolKeyFor(server); k2 != k1 {
		t.Fatal("poolKeyFor rebuilt a different key for the same upstream")
	}
	// A different upstream identity builds a different key.
	other := *server
	other.Proxy = "socks5://127.0.0.1:1080"
	if c.poolKeyFor(&other) == k1 {
		t.Fatal("a different proxy identity collapsed into the same pool key")
	}
}
