// Client-CA pool loading for inbound mTLS (certificate.tls/tlcp
// client_ca_file): one PEM bundle — one or more certificates — into the
// pool each TLS stack verifies client chains against.  Two pools because
// the two stacks read certificates from different parsers: the eTLS fork
// (and the QUIC/pion lines) verify through standard crypto/x509, gotlcp
// through gmsm smx509.

package config

import (
	"crypto/x509"
	"fmt"
	"os"

	"github.com/emmansun/gmsm/smx509"
)

// StdClientCAPool parses the PEM CA bundle at path into a standard
// crypto/x509 pool for the TLS-family listeners (DoT, DoH, DoQ, DoH3,
// DTLS) — eTLS keeps the standard x509 verifier, so the pool type is the
// standard one.
func StdClientCAPool(path string) (*x509.CertPool, error) {
	pem, err := os.ReadFile(path) //nolint:gosec // G304: operator-configured CA bundle path
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("no certificates parsed from %s", path)
	}
	return pool, nil
}

// SMClientCAPool parses the PEM CA bundle at path into an smx509 pool for
// the TLCP-family listeners (TLCP, HTTP-over-TLCP, DTLCP) — gotlcp
// verifies client chains with gmsm's SM2-aware x509.
func SMClientCAPool(path string) (*smx509.CertPool, error) {
	pem, err := os.ReadFile(path) //nolint:gosec // G304: operator-configured CA bundle path
	if err != nil {
		return nil, err
	}
	pool := smx509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("no certificates parsed from %s", path)
	}
	return pool, nil
}
