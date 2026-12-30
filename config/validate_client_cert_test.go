package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestValidateClientCert pins the per-family field split of the outbound
// mTLS block: the standard TLS family takes the single identity pair, the
// TLCP family the GB/T 38636 sign/enc pair, and neither mixes — every
// mismatch is a config error instead of a silently dropped certificate.
func TestValidateClientCert(t *testing.T) {
	// Real files: the validator checks existence, and only that — empty
	// files pass the shape gate (material parse errors surface at the
	// transport's own pair load).
	dir := t.TempDir()
	file := func(name string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		return path
	}
	cert, key := file("cert.pem"), file("cert.key")
	signCert, signKey := file("sign.pem"), file("sign.key")
	encCert, encKey := file("enc.pem"), file("enc.key")

	tests := []struct {
		name    string
		proto   string
		cc      *ClientCertSettings
		wantErr string // "" = valid
	}{
		{"nil block", ProtoTLS, nil, ""},
		{
			"valid single pair", ProtoTLS,
			&ClientCertSettings{CertFile: cert, KeyFile: key}, "",
		},
		{
			"valid single pair on DoH", ProtoHTTPS,
			&ClientCertSettings{CertFile: cert, KeyFile: key}, "",
		},
		{
			"valid single pair on DoQ", ProtoQUIC,
			&ClientCertSettings{CertFile: cert, KeyFile: key}, "",
		},
		{
			"valid single pair on ODoH", ProtoODoH,
			&ClientCertSettings{CertFile: cert, KeyFile: key}, "",
		},
		{
			"incomplete single pair", ProtoTLS,
			&ClientCertSettings{CertFile: cert},
			"must be configured together",
		},
		{
			"sign/enc fields on standard family", ProtoTLS,
			&ClientCertSettings{CertFile: cert, KeyFile: key, SignCertFile: signCert},
			"only valid for TLCP-family",
		},
		{
			"valid dual pair", ProtoTLCP,
			&ClientCertSettings{SignCertFile: signCert, SignKeyFile: signKey, EncCertFile: encCert, EncKeyFile: encKey}, "",
		},
		{
			"valid dual pair on DTLCP", ProtoDTLCP,
			&ClientCertSettings{SignCertFile: signCert, SignKeyFile: signKey, EncCertFile: encCert, EncKeyFile: encKey}, "",
		},
		{
			"valid dual pair on json-tlcp", ProtoJSONTLCP,
			&ClientCertSettings{SignCertFile: signCert, SignKeyFile: signKey, EncCertFile: encCert, EncKeyFile: encKey}, "",
		},
		{
			"incomplete dual pair", ProtoTLCP,
			&ClientCertSettings{SignCertFile: signCert, SignKeyFile: signKey, EncCertFile: encCert},
			"require sign_cert_file",
		},
		{
			"single-pair fields on TLCP", ProtoTLCP,
			&ClientCertSettings{CertFile: cert, KeyFile: key, SignCertFile: signCert, SignKeyFile: signKey, EncCertFile: encCert, EncKeyFile: encKey},
			"only valid for standard-TLS-family",
		},
		{
			"not valid for plain TCP", ProtoTCP,
			&ClientCertSettings{CertFile: cert, KeyFile: key},
			"only valid for TLS-family and TLCP-family",
		},
		{
			"not valid for DNSCrypt", ProtoDNSCrypt,
			&ClientCertSettings{CertFile: cert, KeyFile: key},
			"only valid for TLS-family and TLCP-family",
		},
		{
			"missing file", ProtoTLS,
			&ClientCertSettings{CertFile: filepath.Join(dir, "missing.pem"), KeyFile: key},
			"not found",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := &UpstreamServer{Protocol: tt.proto, ClientCert: tt.cc}
			err := validateClientCert(server)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("valid config rejected: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("invalid config accepted (want %q)", tt.wantErr)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error = %v, want it to contain %q", err, tt.wantErr)
			}
		})
	}
}

// TestValidateClientCert_RecursiveSkipped pins that the recursive upstream
// (no network line) accepts a nil block only — a client certificate has no
// transport to ride.
func TestValidateClientCert_RecursiveSkipped(t *testing.T) {
	server := &UpstreamServer{Protocol: ProtoRecursive}
	if err := validateClientCert(server); err != nil {
		t.Fatalf("nil block on recursive rejected: %v", err)
	}
	server.ClientCert = &ClientCertSettings{CertFile: "a.pem", KeyFile: "a.key"}
	if err := validateClientCert(server); err == nil {
		t.Fatal("client_cert on recursive upstream accepted")
	}
}
