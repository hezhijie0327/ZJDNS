package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"zjdns/config"

	zstamp "zjdns/internal/stamp"
)

// captureStdout runs fn with os.Stdout redirected to a pipe and returns what
// it printed.
func captureStdout(t *testing.T, fn func() error) (string, error) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	saved := os.Stdout
	os.Stdout = w
	defer func() { os.Stdout = saved }()
	fnErr := fn()
	_ = w.Close()
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(r)
	return buf.String(), fnErr
}

func TestRunDNSStampDecodeODoH(t *testing.T) {
	target := (&zstamp.DNSStamp{Proto: zstamp.ProtoODoHTarget, ProviderName: "odoh.example.com", Path: "/dns-query"}).String()
	relay := &zstamp.DNSStamp{Proto: zstamp.ProtoODoHRelay, Address: "1.2.3.4:8443", ProviderName: "relay.example.com", Path: "/proxy"}

	tests := []struct {
		name  string
		stamp string
		relay string
	}{
		{"target", target, ""},
		{"relay ahead of target", relay.String() + "/" + strings.TrimPrefix(target, "sdns://"), "https://relay.example.com:8443/proxy{?targethost,targetpath}"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			out, err := captureStdout(t, func() error { return RunDNSStampDecode(tc.stamp) })
			if err != nil {
				t.Fatalf("RunDNSStampDecode: %v", err)
			}
			var entry config.UpstreamServer
			if err := json.Unmarshal([]byte(out), &entry); err != nil {
				t.Fatalf("output is not an upstream entry: %v\n%s", err, out)
			}
			if entry.Protocol != config.ProtoODOH {
				t.Errorf("protocol = %q, want %q", entry.Protocol, config.ProtoODOH)
			}
			if entry.Address != "https://odoh.example.com/dns-query" {
				t.Errorf("address = %q", entry.Address)
			}
			if entry.ServerName != "odoh.example.com" {
				t.Errorf("server_name = %q, want the provider hostname", entry.ServerName)
			}
			if entry.Relay != tc.relay {
				t.Errorf("relay = %q, want %q", entry.Relay, tc.relay)
			}
		})
	}
}

func TestRunDNSStampDecodeRejectsRelayStamps(t *testing.T) {
	cryptRelay := &zstamp.DNSStamp{Proto: zstamp.ProtoDNSCryptRelay, Address: "5.6.7.8:5443"}
	dnscrypt := &zstamp.DNSStamp{
		Proto:        zstamp.ProtoDNSCrypt,
		Address:      "1.2.3.4:8443",
		ProviderName: "2.dnscrypt-cert.example.com",
		PublicKey:    bytes.Repeat([]byte{0xA5}, 32),
	}
	tests := []struct {
		name  string
		stamp string
		want  string
	}{
		{"relay alone", cryptRelay.String(), "name no upstream"},
		{"DNSCrypt relay ahead of a DNSCrypt server", cryptRelay.String() + "/" + strings.TrimPrefix(dnscrypt.String(), "sdns://"), "not supported ahead of"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := captureStdout(t, func() error { return RunDNSStampDecode(tc.stamp) })
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("RunDNSStampDecode() error = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}
