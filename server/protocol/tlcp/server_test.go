package tlcp

import (
	"slices"
	"testing"
	"zjdns/config"

	"gitee.com/Trisia/gotlcp/dtlcp"
	"gitee.com/Trisia/gotlcp/tlcp"
)

// TestTLCPHandshakePolicy pins the audit fixes: the handshake offers only
// the ECC SM4 suites (ECDHE requires a client certificate per GB/T 38636
// §6.4.5.8 and ZJDNS has no client-CA config) and shares one DTLCP cookie
// secret across connections (GM/T 0128-2023 §6.4.4 stateless cookie).
func TestTLCPHandshakePolicy(t *testing.T) {
	s, err := New(&Options{
		Certificate: &config.TLCPCertificate{SelfSigned: true},
		Domain:      "dns.example.org",
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	wantTLCP := []uint16{tlcp.ECC_SM4_GCM_SM3, tlcp.ECC_SM4_CBC_SM3}
	if !slices.Equal(s.tlcpConfig.CipherSuites, wantTLCP) {
		t.Errorf("TLCP CipherSuites = %v, want %v", s.tlcpConfig.CipherSuites, wantTLCP)
	}
	wantDTLCP := []uint16{dtlcp.ECC_SM4_GCM_SM3, dtlcp.ECC_SM4_CBC_SM3}
	if !slices.Equal(s.dtlcpConfig.CipherSuites, wantDTLCP) {
		t.Errorf("DTLCP CipherSuites = %v, want %v", s.dtlcpConfig.CipherSuites, wantDTLCP)
	}
	if len(s.dtlcpConfig.CookieSecret) != 32 {
		t.Errorf("DTLCP CookieSecret len = %d, want 32", len(s.dtlcpConfig.CookieSecret))
	}
}
