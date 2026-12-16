package tlcp

import (
	"crypto/rand"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"time"
	"zjdns/config"

	"gitee.com/Trisia/gotlcp/dtlcp"
	"gitee.com/Trisia/gotlcp/tlcp"
	"github.com/emmansun/gmsm/sm2"
	"github.com/emmansun/gmsm/smx509"

	zdnsutil "zjdns/internal/dnsutil"
)

// generateSelfSignedSMCerts creates a self-signed SM2 CA and two server
// certificates (signing + encryption) for both TLCP (TCP) and DTLCP (UDP) use.
func generateSelfSignedSMCerts(domain string) (signCert, encCert tlcp.Certificate, dtlcpSignCert, dtlcpEncCert dtlcp.Certificate, err error) {
	caKey, err := sm2.GenerateKey(rand.Reader)
	if err != nil {
		err = fmt.Errorf("generate CA SM2 key: %w", err)
		return signCert, encCert, dtlcpSignCert, dtlcpEncCert, err
	}
	signKey, err := sm2.GenerateKey(rand.Reader)
	if err != nil {
		err = fmt.Errorf("generate sign SM2 key: %w", err)
		return signCert, encCert, dtlcpSignCert, dtlcpEncCert, err
	}
	encKey, err := sm2.GenerateKey(rand.Reader)
	if err != nil {
		err = fmt.Errorf("generate enc SM2 key: %w", err)
		return signCert, encCert, dtlcpSignCert, dtlcpEncCert, err
	}

	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	caSerial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		err = fmt.Errorf("generate CA serial: %w", err)
		return signCert, encCert, dtlcpSignCert, dtlcpEncCert, err
	}
	signSerial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		err = fmt.Errorf("generate sign serial: %w", err)
		return signCert, encCert, dtlcpSignCert, dtlcpEncCert, err
	}
	encSerial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		err = fmt.Errorf("generate enc serial: %w", err)
		return signCert, encCert, dtlcpSignCert, dtlcpEncCert, err
	}

	caTemplate := &smx509.Certificate{
		SerialNumber: caSerial,
		Subject: pkix.Name{
			CommonName:   config.DefaultProjectName + " SM2 Self-Signed Secure DNS CA",
			Organization: []string{config.DefaultProjectName},
			Country:      []string{"CN"},
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(config.DefaultCACertValidity),
		KeyUsage:              smx509.KeyUsageDigitalSignature | smx509.KeyUsageCertSign,
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLen:            1,
	}
	serverTemplate := func(caNotAfter time.Time) *smx509.Certificate {
		tmpl := &smx509.Certificate{
			SerialNumber: new(big.Int),
			Subject:      pkix.Name{CommonName: config.DefaultProjectName + " TLCP"},
			NotBefore:    time.Now(),
			// The leaf must never outlive its signer — clamp to the CA's
			// expiry (zdnsutil.LeafNotAfter).
			NotAfter:    zdnsutil.LeafNotAfter(time.Now(), caNotAfter, config.DefaultServerCertValidity),
			KeyUsage:    smx509.KeyUsageDigitalSignature,
			ExtKeyUsage: []smx509.ExtKeyUsage{smx509.ExtKeyUsageServerAuth},
		}
		if ip := net.ParseIP(domain); ip != nil {
			// IP-literal domain: SM2 clients match the iPAddress SAN — a
			// DNS-name SAN would never match an IP (mirrors tls/certs.go).
			tmpl.IPAddresses = []net.IP{ip}
		} else {
			// "*.domain" covers the "{name}.{domain}" SNI client-name form
			// (one extra label) on TLCP DoT/DTLCP.
			tmpl.DNSNames = []string{domain, "*." + domain}
		}
		return tmpl
	}

	caDER, err := smx509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		err = fmt.Errorf("create CA cert: %w", err)
		return signCert, encCert, dtlcpSignCert, dtlcpEncCert, err
	}
	caCert, err := smx509.ParseCertificate(caDER)
	if err != nil {
		err = fmt.Errorf("parse CA cert: %w", err)
		return signCert, encCert, dtlcpSignCert, dtlcpEncCert, err
	}

	signTmpl := serverTemplate(caCert.NotAfter)
	signTmpl.SerialNumber = signSerial
	signDER, err := smx509.CreateCertificate(rand.Reader, signTmpl, caCert, &signKey.PublicKey, caKey)
	if err != nil {
		err = fmt.Errorf("create sign cert: %w", err)
		return signCert, encCert, dtlcpSignCert, dtlcpEncCert, err
	}

	encTmpl := serverTemplate(caCert.NotAfter)
	encTmpl.SerialNumber = encSerial
	// GB/T 38636-2020 dual-certificate profile: the enc cert carries the
	// key-encipherment/data-encipherment bits — a strict peer validating
	// the encryption certificate's key usage rejects a signature-only cert
	// (gotlcp does not enforce KU, so only strict third-party peers see it).
	encTmpl.KeyUsage = smx509.KeyUsageKeyEncipherment | smx509.KeyUsageDataEncipherment
	encDER, err := smx509.CreateCertificate(rand.Reader, encTmpl, caCert, &encKey.PublicKey, caKey)
	if err != nil {
		err = fmt.Errorf("create enc cert: %w", err)
		return signCert, encCert, dtlcpSignCert, dtlcpEncCert, err
	}

	signCert = tlcp.Certificate{
		Certificate: [][]byte{signDER},
		PrivateKey:  signKey,
	}
	encCert = tlcp.Certificate{
		Certificate: [][]byte{encDER},
		PrivateKey:  encKey,
	}
	dtlcpSignCert = dtlcp.Certificate{
		Certificate: [][]byte{signDER},
		PrivateKey:  signKey,
	}
	dtlcpEncCert = dtlcp.Certificate{
		Certificate: [][]byte{encDER},
		PrivateKey:  encKey,
	}
	return signCert, encCert, dtlcpSignCert, dtlcpEncCert, err
}
