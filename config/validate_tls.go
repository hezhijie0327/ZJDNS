// TLS/TLCP certificate validation: per-protocol certificate settings,
// cert/key file existence, and certificate domain checks.

package config

import (
	"errors"
	"fmt"
	"zjdns/internal/log"

	zdnsutil "zjdns/internal/dnsutil"

	"gitee.com/Trisia/gotlcp/tlcp"
	eTLS "gitlab.com/go-extension/tls"
)

func validateTLSCertificateConfig(cfg *ServerConfig) error {
	tlsCert := &cfg.Server.Certificate.TLS
	// Material is validated only when some listener consumes it (descriptor
	// CertID "tls": tls/quic/https/http3/dtls/odoh).  Certificate PRESENCE
	// is enforced by validateListeners — without it the listener would
	// silently not start.
	if !tlsCert.IsEnabled() {
		return nil
	}

	// Inbound mTLS (RFC 8446 §4.4.2.4): a client_ca_file arms
	// RequireAndVerifyClientCert on the TLS-family listeners.  It is
	// independent of the server-certificate origin, so it is checked
	// before the self-signed early return.
	if tlsCert.ClientCAFile != "" {
		if !zdnsutil.IsValidFilePath(tlsCert.ClientCAFile) {
			return fmt.Errorf("TLS client CA file not found: %s", tlsCert.ClientCAFile)
		}
		if _, err := StdClientCAPool(tlsCert.ClientCAFile); err != nil {
			return fmt.Errorf("load TLS client CA file: %w", err)
		}
	}

	if tlsCert.SelfSigned {
		if tlsCert.CertFile != "" || tlsCert.KeyFile != "" {
			log.Warnf("CONFIG: TLS: self-signed enabled, ignoring cert/key files")
		}
		return nil
	}

	if tlsCert.CertFile == "" || tlsCert.KeyFile == "" {
		return errors.New("certificate.tls.cert_file and certificate.tls.key_file must be configured together, or enable self_signed")
	}
	if !zdnsutil.IsValidFilePath(tlsCert.CertFile) {
		return fmt.Errorf("TLS cert file not found: %s", tlsCert.CertFile)
	}
	if !zdnsutil.IsValidFilePath(tlsCert.KeyFile) {
		return fmt.Errorf("TLS key file not found: %s", tlsCert.KeyFile)
	}
	warnInsecurePerm(tlsCert.KeyFile, "TLS key file")
	if _, err := eTLS.LoadX509KeyPair(tlsCert.CertFile, tlsCert.KeyFile); err != nil {
		return fmt.Errorf("load TLS certificate: %w", err)
	}
	return nil
}

func validateTLCPCertificateConfig(cfg *ServerConfig) error {
	tlcpCert := &cfg.Server.Certificate.TLCP
	if !tlcpCert.IsEnabled() {
		return nil
	}

	// Only require cert validation if at least one listener consumes the
	// TLCP certificate block (descriptor CertID "tlcp": tlcp/http-tlcp/
	// dtlcp ride the same SM2 pair — without the gate a DTLCP-only config
	// would silently skip certificate validation and then silently not
	// listen).
	if !listenerCertEnabled(cfg, "tlcp") {
		return nil
	}

	// Inbound mTLS (GB/T 38636-2020 §6.4.5.5): a client_ca_file arms
	// RequireAndVerifyClientCert on the TLCP-family listeners — the client
	// answers with the dual certificate (§6.4.5.7).  Checked before the
	// self-signed early return, same as the TLS block.
	if tlcpCert.ClientCAFile != "" {
		if !zdnsutil.IsValidFilePath(tlcpCert.ClientCAFile) {
			return fmt.Errorf("TLCP client CA file not found: %s", tlcpCert.ClientCAFile)
		}
		if _, err := SMClientCAPool(tlcpCert.ClientCAFile); err != nil {
			return fmt.Errorf("load TLCP client CA file: %w", err)
		}
	}

	if tlcpCert.SelfSigned {
		return nil
	}
	if !zdnsutil.IsValidFilePath(tlcpCert.SignCertFile) {
		return fmt.Errorf("TLCP sign cert file not found: %s", tlcpCert.SignCertFile)
	}
	if !zdnsutil.IsValidFilePath(tlcpCert.SignKeyFile) {
		return fmt.Errorf("TLCP sign key file not found: %s", tlcpCert.SignKeyFile)
	}
	if !zdnsutil.IsValidFilePath(tlcpCert.EncCertFile) {
		return fmt.Errorf("TLCP enc cert file not found: %s", tlcpCert.EncCertFile)
	}
	if !zdnsutil.IsValidFilePath(tlcpCert.EncKeyFile) {
		return fmt.Errorf("TLCP enc key file not found: %s", tlcpCert.EncKeyFile)
	}
	warnInsecurePerm(tlcpCert.SignKeyFile, "TLCP sign key file")
	warnInsecurePerm(tlcpCert.EncKeyFile, "TLCP enc key file")
	// Verify certificates are loadable.
	if _, err := tlcp.LoadX509KeyPair(tlcpCert.SignCertFile, tlcpCert.SignKeyFile); err != nil {
		return fmt.Errorf("load TLCP sign certificate: %w", err)
	}
	if _, err := tlcp.LoadX509KeyPair(tlcpCert.EncCertFile, tlcpCert.EncKeyFile); err != nil {
		return fmt.Errorf("load TLCP enc certificate: %w", err)
	}
	return nil
}

func validateCertDomain(cfg *ServerConfig) error {
	cert := &cfg.Server.Certificate

	needsDomain := false
	for i := range cfg.Server.Listeners {
		if d, ok := Protocol(cfg.Server.Listeners[i].Proto); ok && d.CertID != "" {
			needsDomain = true
			break
		}
	}
	if !needsDomain {
		return nil
	}

	if cert.Domain == "" {
		return errors.New("certificate.domain is required when certificate-consuming listeners (tls-family/tlcp-family/dnscrypt) are enabled")
	}
	return nil
}
