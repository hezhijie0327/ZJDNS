package hostresolve

import (
	"context"
	"errors"
	"net"
	"slices"
	"testing"
)

// TestPin pins the static name→IP binding stamped upstreams carry
// (draft-denis-dns-stamps §4.3.2): a pinned name never reaches the system
// resolver, the addresses are tried in stamp order, and the name is matched
// case-insensitively.
func TestPin(t *testing.T) {
	var lookups int
	c := newTestCache(t, func(_ context.Context, host string) ([]net.IP, error) {
		lookups++
		return []net.IP{net.ParseIP("203.0.113.1")}, nil
	})
	pinned := []net.IP{net.ParseIP("192.0.2.1"), net.ParseIP("192.0.2.2")}
	c.Pin("Doh.Example.COM", pinned)

	ips, err := c.LookupHost(context.Background(), "doh.example.com")
	if err != nil || !slices.EqualFunc(ips, pinned, net.IP.Equal) {
		t.Fatalf("LookupHost(pinned) = %v, %v — want the pin %v", ips, err, pinned)
	}
	if lookups != 0 {
		t.Fatalf("a pinned name reached the resolver %d times", lookups)
	}

	var dialed []string
	_, _ = c.DialContext(context.Background(), "tcp", "DOH.EXAMPLE.COM:443", &fakeDialer{
		dial: func(_ context.Context, _, addr string) (net.Conn, error) {
			dialed = append(dialed, addr)
			return nil, errors.New("refused")
		},
	})
	if want := []string{"192.0.2.1:443", "192.0.2.2:443"}; !slices.Equal(dialed, want) {
		t.Errorf("dial order = %v, want the pin order %v", dialed, want)
	}
	if _, err := c.DialContext(context.Background(), "tcp", "doh.example.com:443", &fakeDialer{
		dial: func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("refused") },
	}); err == nil {
		t.Error("every pinned address refusing must surface the dial error")
	}

	ua, err := c.ResolveUDPAddr(context.Background(), "doh.example.com:443")
	if err != nil || !ua.IP.Equal(net.ParseIP("192.0.2.1")) || ua.Port != 443 {
		t.Errorf("ResolveUDPAddr(pinned) = %v, %v — want the first pinned address", ua, err)
	}

	// An unpinned name still resolves; a second pin for a bound name ADDS its
	// addresses (another stamp of the same provider: one pool, first-pinned
	// order kept, no duplicates); an empty pin is ignored.
	if ips, err := c.LookupHost(context.Background(), "other.example"); err != nil || !ips[0].Equal(net.ParseIP("203.0.113.1")) || lookups != 1 {
		t.Errorf("unpinned name: ips = %v, lookups = %d, err = %v — want the resolver's answer from one lookup", ips, lookups, err)
	}
	c.Pin("doh.example.com", []net.IP{net.ParseIP("192.0.2.9"), net.ParseIP("192.0.2.2")})
	want := []net.IP{net.ParseIP("192.0.2.1"), net.ParseIP("192.0.2.2"), net.ParseIP("192.0.2.9")}
	if ips, _ := c.LookupHost(context.Background(), "doh.example.com"); !slices.EqualFunc(ips, want, net.IP.Equal) {
		t.Errorf("second pin: LookupHost = %v, want the merged binding %v", ips, want)
	}
	c.Pin("other.example", nil)
	if ips, err := c.LookupHost(context.Background(), "other.example"); err != nil || !ips[0].Equal(net.ParseIP("203.0.113.1")) {
		t.Errorf("empty pin must not bind: ips = %v, err = %v", ips, err)
	}
}

// TestPin_TwoStampsShareProviderName: two stamped upstreams of one provider
// (a DoH and a DoT stamp of the same name, different front-end IPs) must both
// keep their own address — the second stamp used to replace the first
// binding, sending every dial of the name to whichever stamp loaded last.
func TestPin_TwoStampsShareProviderName(t *testing.T) {
	c := New()
	c.Pin("dns.example.net", []net.IP{net.ParseIP("192.0.2.1")})
	c.Pin("dns.example.net", []net.IP{net.ParseIP("192.0.2.10"), net.ParseIP("192.0.2.1")})
	want := []net.IP{net.ParseIP("192.0.2.1"), net.ParseIP("192.0.2.10")}
	if ips, _ := c.LookupHost(context.Background(), "dns.example.net"); !slices.EqualFunc(ips, want, net.IP.Equal) {
		t.Fatalf("shared provider name resolves to %v, want both stamps' addresses %v", ips, want)
	}
}
