// DNS stamp certificate-hash pinning (draft-denis-dns-stamps §6.2.1):
// "Implementations MUST verify at least one certificate in the chain
// matches a provided hash" — on top of the standard RFC 5280 validation
// (the check rides VerifyConnection, which runs after the chain validated),
// and still enforced when skip_tls_verify opts out of WebPKI: the pin is
// then the only authentication left, and the handshake itself proves
// possession of the pinned certificate's private key.  Pins belong to the
// TARGET of a relayed upstream (sdns://<relay>/<target>), so a hop is
// pinned only when it is verified as the pinned name — the ServerName gate
// at the call sites keeps an ODoH relay hop from inheriting the target's
// pins (same rule as server_name inheritance).

package transport

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"net"
	"net/url"
	"zjdns/config"
)

// VerifyCertPins enforces the stamp certificate-hash pins against the
// presented certificate chain: SHA-256 over each certificate's DER
// (draft §4.3.3), a single match admits the handshake.  raw extracts the
// DER — the four TLS stacks in the tree carry chains as *x509.Certificate,
// *smx509.Certificate, or raw bytes.  No pins is a no-op (unchanged
// behaviour); with pins, every non-match is a non-recoverable handshake
// error.
func VerifyCertPins[T any](certs []T, raw func(T) []byte, pins [][]byte) error {
	if len(pins) == 0 {
		return nil
	}
	for _, c := range certs {
		sum := sha256.Sum256(raw(c))
		for _, pin := range pins {
			if bytes.Equal(sum[:], pin) {
				return nil
			}
		}
	}
	return fmt.Errorf("certificate hash mismatch: none of the %d presented certificates matches a stamp pin", len(certs))
}

// StampPinnedName is the verification name the stamp pins belong to:
// server_name, else the hostname of the address (mirrors the per-stack SNI
// derivation).  Pins exist only on stamped upstreams, whose server_name is
// always set — the derivation is the fallback for URL-form addresses.
func StampPinnedName(server *config.UpstreamServer) string {
	if server.ServerName != "" {
		return server.ServerName
	}
	if u, err := url.Parse(server.Address); err == nil && u.Hostname() != "" {
		return u.Hostname()
	}
	if h, _, err := net.SplitHostPort(server.Address); err == nil {
		return h
	}
	return server.Address
}
