package tls

import (
	"testing"
	"zjdns/config"
)

// TestPoolKeyForZeroAlloc pins the per-upstream key cache: the DoT/DoQ/DTLS
// pool lookups keyed on a string every query rebuilt (transportKey plus the
// TLS-session suffix) — the identity is immutable per upstream pointer, so
// the lookup must be allocation-free.
func TestPoolKeyForZeroAlloc(t *testing.T) {
	c := New(nil, nil, nil, nil, nil, nil, nil, nil, 0)
	t.Cleanup(c.Close)
	server := &config.UpstreamServer{
		Address:    "dns.example.com:853",
		ServerName: "dns.example.com",
		CertHashes: [][]byte{make([]byte, 32)},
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
	other.CertHashes = nil
	if c.poolKeyFor(&other) == k1 {
		t.Fatal("a different TLS identity collapsed into the same pool key")
	}
}
