package config

import (
	"bytes"
	"os"
	"strings"
	"testing"
	"zjdns/internal/log"
)

// ddrHTTPConfig builds a DDR-enabled config whose port 443 aggregates the
// HTTPS and HTTP/3 listeners, each carrying its own endpoint path.
func ddrHTTPConfig(h3Path string) *ServerConfig {
	return &ServerConfig{
		Server: ServerSettings{
			Certificate: CertificateSettings{Domain: "dns.example.com"},
			Features:    FeatureFlags{DDR: DDRSettings{IPv4: "192.0.2.1"}},
			Listeners: []ListenerConfig{
				{Proto: ProtoHTTPS, Port: "443", Path: "/dns-query"},
				{Proto: ProtoHTTP3, Port: "443", Path: h3Path},
			},
		},
	}
}

// TestDDR_DivergentDohpathWarns pins the RFC 9462 §4 aggregation honesty:
// one SVCB record per port carries ONE dohpath, so two HTTP endpoints with
// different paths on the same port can only advertise one — the operator
// must hear which path won.
func TestDDR_DivergentDohpathWarns(t *testing.T) {
	var buf bytes.Buffer
	log.Default.SetOutput(&buf)
	t.Cleanup(func() { log.Default.SetOutput(os.Stdout) })

	addDDRRecords(ddrHTTPConfig("/dns-query-3"))

	if !strings.Contains(buf.String(), "different paths") {
		t.Fatalf("aggregating /dns-query and /dns-query-3 on port 443 emitted no divergence warning: %q", buf.String())
	}
}

// TestDDR_AgreedDohpathQuiet pins the no-noise half: endpoints that share
// one path aggregate without any warning.
func TestDDR_AgreedDohpathQuiet(t *testing.T) {
	var buf bytes.Buffer
	log.Default.SetOutput(&buf)
	t.Cleanup(func() { log.Default.SetOutput(os.Stdout) })

	addDDRRecords(ddrHTTPConfig("/dns-query"))

	if strings.Contains(buf.String(), "different paths") {
		t.Fatalf("shared-path aggregation must not warn: %q", buf.String())
	}
}
