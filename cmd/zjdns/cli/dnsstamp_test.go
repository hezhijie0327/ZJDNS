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
// it printed.  The pipe is drained concurrently: the OS pipe buffer is small
// (4 KiB on Windows), so a print larger than the buffer would block forever
// if nothing read it until fn returned.
func captureStdout(t *testing.T, fn func() error) (string, error) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	saved := os.Stdout
	os.Stdout = w
	// A deferred restore + close also unwinds a t.Fatal inside fn (Goexit).
	defer func() {
		os.Stdout = saved
		_ = w.Close()
	}()
	var buf bytes.Buffer
	done := make(chan struct{})
	go func() {
		_, _ = buf.ReadFrom(r)
		close(done)
	}()
	fnErr := fn()
	_ = w.Close()
	<-done
	_ = r.Close() // the drain goroutine has exited — the read end leaks otherwise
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
			if entry.Protocol != config.ProtoODoH {
				t.Errorf("protocol = %q, want %q", entry.Protocol, config.ProtoODoH)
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

func TestRunDNSStampDecodeDNSCryptRelayTarget(t *testing.T) {
	dnscrypt := &zstamp.DNSStamp{
		Proto:        zstamp.ProtoDNSCrypt,
		Address:      "1.2.3.4:8443",
		ProviderName: "2.dnscrypt-cert.example.com",
		PublicKey:    bytes.Repeat([]byte{0xA5}, 32),
	}
	relay := &zstamp.DNSStamp{Proto: zstamp.ProtoDNSCryptRelay, Address: "5.6.7.8:5443"}
	out, err := captureStdout(t, func() error {
		return RunDNSStampDecode(relay.String() + "/" + strings.TrimPrefix(dnscrypt.String(), "sdns://"))
	})
	if err != nil {
		t.Fatalf("RunDNSStampDecode: %v", err)
	}
	var entry config.UpstreamServer
	if err := json.Unmarshal([]byte(out), &entry); err != nil {
		t.Fatalf("output is not an upstream entry: %v\n%s", err, out)
	}
	if entry.Protocol != config.ProtoDNSCrypt {
		t.Errorf("protocol = %q", entry.Protocol)
	}
	if entry.Address != "1.2.3.4:8443" {
		t.Errorf("address = %q", entry.Address)
	}
	if entry.Relay != "5.6.7.8:5443" {
		t.Errorf("anonymized_relay = %q", entry.Relay)
	}
	if entry.ServerName != "2.dnscrypt-cert.example.com" {
		t.Errorf("server_name = %q", entry.ServerName)
	}
	if entry.PublicKey == "" {
		t.Error("public_key missing")
	}
}

func TestRunDNSStampDecodeRejectsRelayStamps(t *testing.T) {
	cryptRelay := &zstamp.DNSStamp{Proto: zstamp.ProtoDNSCryptRelay, Address: "5.6.7.8:5443"}
	_, err := captureStdout(t, func() error { return RunDNSStampDecode(cryptRelay.String()) })
	if err == nil || !strings.Contains(err.Error(), "name no upstream") {
		t.Errorf("RunDNSStampDecode() error = %v, want it to contain %q", err, "name no upstream")
	}
}

func TestRunDNSStampDecodeRejectsMismatchedRelay(t *testing.T) {
	// A DNSCrypt relay ahead of an ODoH target: the config loader rejects
	// the pair, so a decoded entry would never reload.
	relay := &zstamp.DNSStamp{Proto: zstamp.ProtoDNSCryptRelay, Address: "5.6.7.8:5443"}
	target := &zstamp.DNSStamp{Proto: zstamp.ProtoODoHTarget, ProviderName: "odoh.example.com", Path: "/dns-query"}
	_, err := captureStdout(t, func() error {
		return RunDNSStampDecode(relay.String() + "/" + strings.TrimPrefix(target.String(), "sdns://"))
	})
	if err == nil || !strings.Contains(err.Error(), "does not apply to") {
		t.Errorf("RunDNSStampDecode() error = %v, want it to contain %q", err, "does not apply to")
	}
}
