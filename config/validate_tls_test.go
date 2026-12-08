package config

import (
	"strings"
	"testing"
)

// TestValidateListeners_NoCertWithTLSFamily pins the certificate-sufficiency
// gate: any enabled TLS-family listener without certificate.tls fails
// validation up front — previously validation passed and the listener was
// silently not created (every TLS-family listener is gated on
// Certificate.TLS.IsEnabled()).
func TestValidateListeners_NoCertWithTLSFamily(t *testing.T) {
	for name, proto := range map[string]string{
		"tls":   ProtoTLS,
		"quic":  ProtoQUIC,
		"https": ProtoHTTPS,
		"http3": ProtoHTTP3,
		"dtls":  ProtoDTLS,
		"odoh":  ProtoODOH,
	} {
		t.Run(name, func(t *testing.T) {
			cfg := &ServerConfig{}
			cfg.Server.Listeners = []ListenerConfig{{Proto: proto, Port: "853"}}
			err := validateListeners(cfg)
			if err == nil {
				t.Fatalf("%s listener without certificate.tls passed validation — the listener would silently never be created", name)
			}
			if !strings.Contains(err.Error(), "certificate.tls") {
				t.Fatalf("error = %v, want a certificate.tls requirement", err)
			}
		})
	}
}

// TestValidateTLSCertificateConfig_DTLSOnlyBadCertPath pins the DTLS gap: a
// DTLS-only deployment's cert/key files must run the same checks as every
// other TLS-family protocol (DTLS was missing from the family list, deferring
// file errors to listener init).
func TestValidateTLSCertificateConfig_DTLSOnlyBadCertPath(t *testing.T) {
	cfg := &ServerConfig{}
	cfg.Server.Listeners = []ListenerConfig{{Proto: ProtoDTLS, Port: "853"}}
	cfg.Server.Certificate.TLS = TLSCertificate{CertFile: "/nonexistent/cert.pem", KeyFile: "/nonexistent/key.pem"}
	err := validateTLSCertificateConfig(cfg)
	if err == nil {
		t.Fatal("DTLS-only config with missing cert files passed validation")
	}
	if !strings.Contains(err.Error(), "not found") {
		t.Fatalf("error = %v, want the cert-file-not-found path", err)
	}
}

// TestValidateListeners_TLCPCertGate pins the same gate for the TLCP family.
func TestValidateListeners_TLCPCertGate(t *testing.T) {
	cfg := &ServerConfig{}
	cfg.Server.Listeners = []ListenerConfig{{Proto: ProtoDTLCP, Port: "853"}}
	err := validateListeners(cfg)
	if err == nil {
		t.Fatal("dtlcp listener without certificate.tlcp passed validation")
	}
	if !strings.Contains(err.Error(), "certificate.tlcp") {
		t.Fatalf("error = %v, want a certificate.tlcp requirement", err)
	}
}

// TestValidateListeners_UnknownProtoAndDuplicate pins the table-driven
// listener checks.
func TestValidateListeners_UnknownProtoAndDuplicate(t *testing.T) {
	cfg := &ServerConfig{}
	cfg.Server.Listeners = []ListenerConfig{{Proto: "bogus"}}
	if err := validateListeners(cfg); err == nil || !strings.Contains(err.Error(), "unknown proto") {
		t.Fatalf("unknown proto error = %v", err)
	}
	cfg.Server.Listeners = []ListenerConfig{{Proto: ProtoUDP}, {Proto: ProtoUDP}}
	if err := validateListeners(cfg); err == nil || !strings.Contains(err.Error(), "duplicate proto") {
		t.Fatalf("duplicate proto error = %v", err)
	}
}
