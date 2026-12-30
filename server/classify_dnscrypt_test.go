package server

import (
	"crypto/ed25519"
	"encoding/hex"
	"testing"
	"zjdns/config"
	"zjdns/internal/dnscryptcrypto"

	serverdnscrypt "zjdns/server/protocol/dnscrypt"
)

// TestClassifySharedDNSCryptRoutesRelayMagic pins the shared-port
// classification contract: an anonymized relay datagram — including the
// ≥1200-byte shapes the QUIC long-header rule claims (the magic opens
// 0xff×8, and the PQ inner query rides exactly there) — must classify as
// dnscrypt, or the demux hands it to quic-go, which swallows it silently
// as an invalid Initial and the relay blackholes.
func TestClassifySharedDNSCryptRoutesRelayMagic(t *testing.T) {
	seed := make([]byte, 32)
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	ds, err := serverdnscrypt.New(&config.DNSCryptCertificate{
		PrivateKey: hex.EncodeToString(priv),
		PublicKey:  hex.EncodeToString(pub),
	}, &config.RelayPolicy{}, "", "8443", "2.dnscrypt-cert.test.example", nil)
	if err != nil {
		t.Fatalf("dnscrypt server: %v", err)
	}
	s := &Server{dnscryptServer: ds}

	// ≥1200B relay datagram: 0xff×8 prefix satisfies the QUIC long-header
	// byte range (first ≥ 0xC0) and size floor.
	relay := make([]byte, 1500)
	copy(relay, dnscryptcrypto.AnonymizedMagic[:])
	for i := len(dnscryptcrypto.AnonymizedMagic); i < len(relay); i++ {
		relay[i] = 0xAA
	}
	if got := s.classifySharedDNSCrypt(relay); got != "dnscrypt" {
		t.Fatalf("1500-byte anonymized relay datagram classified %q — the shared-port demux hands it to QUIC, which swallows it (relay blackhole)", got)
	}

	// A PQ-resumption client-magic datagram still classifies (the
	// pre-existing contract — the relay addition must not shadow it).
	enc := make([]byte, 256)
	copy(enc, dnscryptcrypto.PQResumeMagic[:])
	if got := s.classifySharedDNSCrypt(enc); got != "dnscrypt" {
		t.Fatalf("client-magic datagram classified %q, want dnscrypt", got)
	}

	// Plain DNS and QUIC-shaped bytes fall through to the demux ladder.
	plain := make([]byte, 512)
	plain[0] = 0xab
	plain[2], plain[3] = 0x01, 0x00 // standard query flags
	if got := s.classifySharedDNSCrypt(plain); got != "" {
		t.Fatalf("plain-DNS datagram classified %q, want empty (fall through to demux)", got)
	}
}

// TestRelayHandlesNilRelay pins the nil-relay contract: without the
// anonymized rider configured, a relay-shaped datagram does NOT classify
// as dnscrypt (the demux ladder decides).
func TestRelayHandlesNilRelay(t *testing.T) {
	seed := make([]byte, 32)
	priv := ed25519.NewKeyFromSeed(seed)
	ds, err := serverdnscrypt.New(&config.DNSCryptCertificate{
		PrivateKey: hex.EncodeToString(priv),
		PublicKey:  hex.EncodeToString(priv.Public().(ed25519.PublicKey)),
	}, nil, "", "8443", "2.dnscrypt-cert.test.example", nil)
	if err != nil {
		t.Fatalf("dnscrypt server: %v", err)
	}
	relay := make([]byte, 1500)
	copy(relay, dnscryptcrypto.AnonymizedMagic[:])
	if ds.RelayHandles(relay) {
		t.Fatal("relay-shaped datagram classified with no relay configured")
	}
}
