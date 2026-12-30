package tls

import (
	"testing"
	"zjdns/config"
)

// TestDOHEndpointKeyDistinguishesTLSSettings pins the TLS-session key fix:
// the transport cache is keyed by the host|sni|skipVerify|proxy tuple, and
// the cached client carries the FIRST upstream's TLS configuration — two
// upstreams sharing the tuple but differing in certificate-hash pins (or a
// ClientHello fingerprint or a client identity) must not share it, or the
// second one's pins are never checked on the shared client.
func TestDOHEndpointKeyDistinguishesTLSSettings(t *testing.T) {
	c := New(nil, nil, nil, nil, nil, nil, nil, nil, 0)
	t.Cleanup(c.Close)
	mk := func(hashes [][]byte) *config.UpstreamServer {
		return &config.UpstreamServer{
			Address:    "https://dns.example.com/dns-query",
			ServerName: "dns.example.com",
			CertHashes: hashes,
		}
	}
	ea, err := c.dohEndpointFor(mk(nil))
	if err != nil {
		t.Fatal(err)
	}
	eb, err := c.dohEndpointFor(mk([][]byte{make([]byte, 32)}))
	if err != nil {
		t.Fatal(err)
	}
	if ea.key == eb.key {
		t.Fatal("upstreams differing only in certificate pins share the transport cache key — the shared client never checks the second one's pins")
	}
}
