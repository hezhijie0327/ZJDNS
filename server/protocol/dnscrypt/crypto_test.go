package dnscrypt

import (
	"bytes"
	"testing"
	"time"
	"zjdns/config"
	"zjdns/dnscert"
	dnscryptcrypto "zjdns/internal/dnscryptcrypto"
)

// shortWindowServer builds a server whose current certificate window ends
// `validity` seconds from now (the short-lived-certificate scenario), with
// the ticket-key ring initialized for sealing.
func shortWindowServer(t *testing.T, validity uint32) (*Server, *dnscryptcrypto.CertPair) {
	t.Helper()
	srv, err := New(testCfg(), nil, "", "0", "2.dnscrypt-cert.example.com", nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	cfg := testCfg()
	sk, pk, err := dnscryptcrypto.GenerateRandomKeyPair()
	if err != nil {
		t.Fatalf("GenerateRandomKeyPair: %v", err)
	}
	rc := &dnscert.ResolverConfig{
		ProviderName: "2.dnscrypt-cert.example.com",
		PublicKey:    cfg.PublicKey,
		PrivateKey:   cfg.PrivateKey,
		ResolverSk:   dnscryptcrypto.HexEncodeKey(sk[:]),
		ResolverPk:   dnscryptcrypto.HexEncodeKey(pk[:]),
	}
	now := dnscryptcrypto.NowUnix32()
	pair, err := rc.NewCertPair(now-60, now+validity)
	if err != nil {
		t.Fatalf("NewCertPair: %v", err)
	}
	srv.mu.Lock()
	srv.keys = []keyEntry{newKeyEntry(pair)}
	srv.mu.Unlock()
	return srv, pair
}

// TestTicketExpiryCappedByCertNotAfter pins the server-side ticket cap: the
// minted ticket's plaintext expiry never exceeds the issuing certificate's
// NotAfter, so a ticket cannot authenticate past its certificate window even
// when DefaultDNSCryptPQTicketLifetime would run longer; a normally-lived
// window keeps the full ticket lifetime.  The ts-end field stays bound to
// the certificate NotAfter in both cases.
func TestTicketExpiryCappedByCertNotAfter(t *testing.T) {
	for _, tc := range []struct {
		name     string
		validity uint32
	}{
		{"short window caps expiry at NotAfter", 120},
		{"full window keeps the ticket lifetime", uint32((24*time.Hour - time.Hour) / time.Second)}, //nolint:gosec // G115: test window — protocol-bounded uint32
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, pair := shortWindowServer(t, tc.validity)
			q := &dnscryptcrypto.EncryptedQuery{
				ESVersion:     dnscryptcrypto.XWingPQ,
				ClientMagic:   pair.PQ.ClientMagic,
				PQCertContext: pair.PQ.PqCertContext,
				PQCiphertext:  bytes.Repeat([]byte{0x11}, dnscryptcrypto.PQCiphertextSize),
			}
			copy(q.Nonce[:dnscryptcrypto.NonceSize/2], bytes.Repeat([]byte{0x22}, dnscryptcrypto.NonceSize/2))
			r := &dnscryptcrypto.EncryptedResponse{ESVersion: dnscryptcrypto.XWingPQ, Nonce: q.Nonce}

			_, err := srv.encryptPQ([]byte("payload"), q, r, 0)
			if err != nil {
				t.Fatalf("encryptPQ: %v", err)
			}

			ticket, _, err := dnscryptcrypto.PQParseControlBlock(r.PQControl)
			if err != nil {
				t.Fatalf("PQParseControlBlock: %v", err)
			}
			ring := srv.ticketKeys.Load()
			plain, err := dnscryptcrypto.PQOpenTicket(&ring.cur.key, &ring.cur.id, ticket)
			if err != nil {
				t.Fatalf("PQOpenTicket: %v", err)
			}
			info, err := dnscryptcrypto.DecodeTicketPlaintext(plain)
			if err != nil {
				t.Fatalf("DecodeTicketPlaintext: %v", err)
			}

			if info.TSEnd != pair.Classical.NotAfter {
				t.Fatalf("ticket ts-end = %d, want the certificate NotAfter %d", info.TSEnd, pair.Classical.NotAfter)
			}
			if tc.validity <= uint32(config.DefaultDNSCryptPQTicketLifetime/time.Second) { //nolint:gosec // G115: test window — protocol-bounded uint32
				if info.Expiry != pair.Classical.NotAfter {
					t.Fatalf("ticket expiry = %d, want capped at the certificate NotAfter %d", info.Expiry, pair.Classical.NotAfter)
				}
			} else if info.Expiry >= pair.Classical.NotAfter {
				t.Fatalf("uncapped window must keep the ticket lifetime below the certificate NotAfter (expiry=%d not_after=%d)", info.Expiry, pair.Classical.NotAfter)
			}
		})
	}
}
