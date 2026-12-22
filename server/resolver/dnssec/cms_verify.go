package dnssec

import (
	"crypto/x509"
	"errors"
	"fmt"
	"zjdns/internal/cms"
)

// icannRootCAPEM is the ICANN Root CA certificate (serial 1, valid
// 2009-12-23 → 2029-12-18, SHA-256 fingerprint
// aee89906d7cc60c5e151f3bb923abf8a1b28dc855d5e2127cb524ead4aad603d): the
// issuer of the detached CMS signature IANA publishes beside
// root-anchors.xml (RFC 7958 §4).  Embedding it pins the CMS verification
// against a compromised data.iana.org TLS CA — HTTPS alone (the RFC's
// SHOULD) is the first line, this signature is the second.
const icannRootCAPEM = `-----BEGIN CERTIFICATE-----
MIIDdzCCAl+gAwIBAgIBATANBgkqhkiG9w0BAQsFADBdMQ4wDAYDVQQKEwVJQ0FO
TjEmMCQGA1UECxMdSUNBTk4gQ2VydGlmaWNhdGlvbiBBdXRob3JpdHkxFjAUBgNV
BAMTDUlDQU5OIFJvb3QgQ0ExCzAJBgNVBAYTAlVTMB4XDTA5MTIyMzA0MTkxMloX
DTI5MTIxODA0MTkxMlowXTEOMAwGA1UEChMFSUNBTk4xJjAkBgNVBAsTHUlDQU5O
IENlcnRpZmljYXRpb24gQXV0aG9yaXR5MRYwFAYDVQQDEw1JQ0FOTiBSb290IENB
MQswCQYDVQQGEwJVUzCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAKDb
cLhPNNqc1NB+u+oVvOnJESofYS9qub0/PXagmgr37pNublVThIzyLPGCJ8gPms9S
G1TaKNIsMI7d+5IgMy3WyPEOECGIcfqEIktdR1YWfJufXcMReZwU4v/AdKzdOdfg
ONiwc6r70duEr1IiqPbVm5T05l1e6D+HkAvHGnf1LtOPGs4CHQdpIUcy2kauAEy2
paKcOcHASvbTHK7TbbvHGPB+7faAztABLoneErruEcumetcNfPMIjXKdv1V1E3C7
MSJKy+jAqqQJqjZoQGB0necZgUMiUv7JK1IPQRM2CXJllcyJrm9WFxY0c1KjBO29
iIKK69fcglKcBuFShUECAwEAAaNCMEAwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8B
Af8EBAMCAf4wHQYDVR0OBBYEFLpS6UmDJIZSL8eZzfyNa2kITcBQMA0GCSqGSIb3
DQEBCwUAA4IBAQAP8emCogqHny2UYFqywEuhLys7R9UKmYY4suzGO4nkbgfPFMfH
6M+Zj6owwxlwueZt1j/IaCayoKU3QsrYYoDRolpILh+FPwx7wseUEV8ZKpWsoDoD
2JFbLg2cfB8u/OlE4RYmcxxFSmXBg0yQ8/IoQt/bxOcEEhhiQ168H2yE5rxJMt9h
15nu5JBSewrCkYqYYmaxyOC3WrVGfHZxVI7MpIFcGdvSb2a1uyuua8l0BKgk3ujF
0/wsHNeP22qNyVO+XVBzrM8fk8BSUFuiT/6tZTYXRtEt5aKQZgXbKU5dUF3jT9qg
j/Br5BZw3X/zd325TvnswzMC1+ljLzHnQGGk
-----END CERTIFICATE-----`

// verifyRootAnchorCMS verifies the detached CMS signature IANA publishes
// beside root-anchors.xml (RFC 7958 §4): the SignedData must carry the exact
// XML bytes as its content and the signer must chain to the embedded ICANN
// Root CA.  The CMS carries the signer certificate; only the root is pinned
// here, so a signer rollover does not require a code change.  The p7s is
// untrusted input down to the last byte: DER-only parsing into fixed types
// is what bounds what its bytes can make the verifier do before the
// signature is checked.
func verifyRootAnchorCMS(xml, p7s []byte) error {
	// Detached signature (RFC 7958 §4): the XML travels beside the .p7s, so
	// it is supplied to the verifier as the signed content.
	roots, err := icannRootPool()
	if err != nil {
		return err
	}
	if err := cms.VerifyDetached(p7s, xml, cms.Options{Roots: roots}); err != nil {
		return fmt.Errorf("root-anchors CMS verification failed: %w", err)
	}
	return nil
}

// icannRootPool holds the single trust anchor of the root-anchors signature.
func icannRootPool() (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(icannRootCAPEM)) {
		return nil, errors.New("embedded ICANN Root CA unparsable")
	}
	return pool, nil
}
