package dnscert

import (
	"testing"
	"time"

	dnscryptcrypto "zjdns/internal/dnscryptcrypto"
)

// TestNewCertSerialIsTsStart pins the §5.5 rotation signal: the serial is the
// certificate's ts_start — deterministic per window, monotonic across
// windows — so a client seeing a higher serial switches to the newer
// certificate.  (The reference encrypted-dns-server hardcodes serial 1,
// which carries no rotation information.)
func TestNewCertSerialIsTsStart(t *testing.T) {
	rc, err := GenerateResolverConfig("example.com", nil)
	if err != nil {
		t.Fatalf("GenerateResolverConfig: %v", err)
	}
	now := uint32(time.Now().Unix()) //nolint:gosec // G115: Unix timestamps fit uint32 until 2106 — certificate windows are unsigned by protocol definition
	notBefore := now - 3600
	notAfter := now + 3600

	classical, err := rc.NewCert(notBefore, notAfter)
	if err != nil {
		t.Fatalf("NewCert: %v", err)
	}
	if classical.Serial != notBefore {
		t.Fatalf("classical Serial = %d, want ts_start %d", classical.Serial, notBefore)
	}
	pq, err := rc.NewPQCert(notBefore, notAfter)
	if err != nil {
		t.Fatalf("NewPQCert: %v", err)
	}
	if pq.Serial != notBefore {
		t.Fatalf("PQ Serial = %d, want ts_start %d", pq.Serial, notBefore)
	}
}

// TestNewCertPairSerialAlignment verifies both certs of a window share the
// same serial (= ts_start) and validity interval, and verify against the
// provider public key.
func TestNewCertPairSerialAlignment(t *testing.T) {
	rc, err := GenerateResolverConfig("example.com", nil)
	if err != nil {
		t.Fatalf("GenerateResolverConfig: %v", err)
	}
	now := uint32(time.Now().Unix()) //nolint:gosec // G115: Unix timestamps fit uint32 until 2106 — certificate windows are unsigned by protocol definition
	pair, err := rc.NewCertPair(now-3600, now+3600)
	if err != nil {
		t.Fatalf("NewCertPair: %v", err)
	}
	if pair.Classical.Serial != pair.PQ.Serial {
		t.Fatalf("serial mismatch: classical=%d pq=%d", pair.Classical.Serial, pair.PQ.Serial)
	}
	if pair.Classical.NotBefore != pair.PQ.NotBefore || pair.Classical.NotAfter != pair.PQ.NotAfter {
		t.Fatalf("validity mismatch: classical=[%d,%d] pq=[%d,%d]",
			pair.Classical.NotBefore, pair.Classical.NotAfter, pair.PQ.NotBefore, pair.PQ.NotAfter)
	}

	serverPK, err := dnscryptcrypto.HexDecodeKey(rc.PublicKey)
	if err != nil {
		t.Fatalf("HexDecodeKey: %v", err)
	}
	for _, cert := range []*dnscryptcrypto.Certificate{pair.Classical, pair.PQ} {
		if !cert.VerifySignature(serverPK) {
			t.Fatalf("%s certificate signature does not verify", cert.ESVersion)
		}
		if !cert.IsDateValid() {
			t.Fatalf("%s certificate window does not include now", cert.ESVersion)
		}
	}
}

// TestNewCertSerialMonotonicAcrossWindows verifies a later window serializes
// a strictly higher serial — the client-side "higher serial wins" selection
// then follows certificate rotation (§5.5).
func TestNewCertSerialMonotonicAcrossWindows(t *testing.T) {
	rc, err := GenerateResolverConfig("example.com", nil)
	if err != nil {
		t.Fatalf("GenerateResolverConfig: %v", err)
	}
	now := uint32(time.Now().Unix()) //nolint:gosec // G115: Unix timestamps fit uint32 until 2106 — certificate windows are unsigned by protocol definition

	old, err := rc.NewCert(now-7200, now-3600)
	if err != nil {
		t.Fatalf("NewCert(old): %v", err)
	}
	cur, err := rc.NewCert(now-3600, now+3600)
	if err != nil {
		t.Fatalf("NewCert(current): %v", err)
	}
	if cur.Serial <= old.Serial {
		t.Fatalf("serial not monotonic: old=%d current=%d", old.Serial, cur.Serial)
	}
}
