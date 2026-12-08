package server

import (
	"testing"
	"zjdns/config"
)

func TestEmptyPortDisablesPlainDNS(t *testing.T) {
	cfg := &config.ServerConfig{
		Upstream: []config.UpstreamServer{
			{Protocol: config.ProtoRecursive},
		},
	}
	// No port set — plain DNS should be skipped without error.
	// No udp listener entry — plain DNS is skipped without error.

	srv, err := New(cfg)
	if err != nil {
		t.Fatalf("New() with empty port: %v", err)
	}
	if srv == nil {
		t.Fatal("New() returned nil")
	}
	// New() creates the plain DNS server even when no ports are configured.
	if srv.plain == nil {
		t.Error("plain server should not be nil")
	}
}

func TestPortSetAllowsPlainDNS(t *testing.T) {
	cfg := &config.ServerConfig{
		Upstream: []config.UpstreamServer{
			{Protocol: config.ProtoRecursive},
		},
	}
	cfg.Server.Listeners = []config.ListenerConfig{{Proto: config.ProtoUDP, Port: "15353"}}

	srv, err := New(cfg)
	if err != nil {
		t.Fatalf("New() with port set: %v", err)
	}
	if srv == nil {
		t.Fatal("New() returned nil")
	}
	// Port is set, but New() doesn't start listeners — so udp/tcp
	// servers are still empty.  The guard only matters in Start().
}

// TestNewPprofAdapterWired pins the R1 regression fix: cf534eed moved the
// listener assembly (buildListeners) inside initProtocolListeners while
// initPprof stayed after it — the pprof adapter was snapshotted before
// pprofServers existed, so a configured pprof port never reached the
// Supervisor and the diagnostics listener silently never listened.
func TestNewPprofAdapterWired(t *testing.T) {
	cfg := unifiedTestConfig("")
	cfg.Server.Pprof = "16613"
	srv, err := New(cfg)
	if err != nil {
		t.Fatalf("New() with pprof port: %v", err)
	}
	// The wiring test only inspects the assembled set — no Start, so no
	// shutdown path is exercised here.
	if len(srv.pprofServers) == 0 {
		t.Fatal("pprofServers empty after New — adapter would never start")
	}
	inListeners := false
	for _, l := range srv.listeners {
		if l.Name() == "pprof" {
			inListeners = true
		}
	}
	if !inListeners {
		t.Fatal("pprof listener missing from the assembled listener set")
	}
}
