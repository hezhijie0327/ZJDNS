package config

import (
	"context"
	"net"
	"testing"
	"zjdns/internal/hostresolve"
	zstamp "zjdns/internal/stamp"
)

// TestResolveStamp_PortOnProviderName: a DoT stamp may carry its port on
// the provider name — the form public stamp lists use
// (draft-denis-dns-stamps §4.3.2).  Taking the bare address as the dial
// target sent such upstreams to the default port.
func TestResolveStamp_PortOnProviderName(t *testing.T) {
	dot := (&zstamp.DNSStamp{Proto: zstamp.ProtoDOT, Address: "192.0.2.1", ProviderName: "dot.example.com:8533"}).String()
	server := &UpstreamServer{Address: dot}
	if err := resolveStamp(server, 0, "upstreams"); err != nil {
		t.Fatalf("resolveStamp: %v", err)
	}
	if server.Address != "192.0.2.1:8533" {
		t.Errorf("address = %q, want the provider name's port on the dial address", server.Address)
	}
	if server.ServerName != "dot.example.com" {
		t.Errorf("server_name = %q, want the hostname without its port", server.ServerName)
	}
}

// TestResolveStamp_PinsProviderName: the stamp address is the server's own
// (draft-denis-dns-stamps §4.3.2) — the provider name resolves to it without
// the system resolver, whose bootstrap dependency the stamp removes.
func TestResolveStamp_PinsProviderName(t *testing.T) {
	doh := (&zstamp.DNSStamp{
		Proto: zstamp.ProtoDOH, Address: "192.0.2.1", ProviderName: "pin-check.example", Path: "/dns-query",
		BootstrapIPs: []string{"192.0.2.2"},
	}).String()
	server := &UpstreamServer{Address: doh}
	if err := resolveStamp(server, 0, "upstreams"); err != nil {
		t.Fatalf("resolveStamp: %v", err)
	}
	if server.Address != "https://pin-check.example:443/dns-query" {
		t.Errorf("address = %q, want the DoH URL on the provider name", server.Address)
	}
	// pin-check.example resolves nowhere in the public DNS: the answer can
	// only have come from the stamp.
	ips, err := hostresolve.Default.LookupHost(context.Background(), "pin-check.example")
	if err != nil || len(ips) != 2 || !ips[0].Equal(net.ParseIP("192.0.2.1")) || !ips[1].Equal(net.ParseIP("192.0.2.2")) {
		t.Errorf("provider name lookup = %v, %v — want the stamp address then the bootstrap list", ips, err)
	}
}
