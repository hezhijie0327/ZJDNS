package odoh

import "testing"

// benchDNSMessage is a 40-byte stub-resolver query on the wire: header,
// www.bench.test. A IN, and an EDNS(0) OPT with UDP size 1232.
var benchDNSMessage = []byte{
	0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
	0x03, 'w', 'w', 'w', 0x05, 'b', 'e', 'n', 'c', 'h', 0x04, 't', 'e', 's', 't', 0x00,
	0x00, 0x01, 0x00, 0x01,
	0x00, 0x00, 0x29, 0x04, 0xd0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
}

// benchKeyPair returns the seeded benchmark target key.
func benchKeyPair(b *testing.B) *KeyPair {
	b.Helper()
	kp, err := NewKeyPairFromSeed(DefaultKEMID, DefaultKDFID, DefaultAEADID, make([]byte, keySeedSize))
	if err != nil {
		b.Fatalf("NewKeyPairFromSeed: %v", err)
	}
	return kp
}

func BenchmarkKeyPairFromSeed(b *testing.B) {
	seed := make([]byte, keySeedSize)
	b.ReportAllocs()
	for b.Loop() {
		_, _ = NewKeyPairFromSeed(DefaultKEMID, DefaultKDFID, DefaultAEADID, seed)
	}
}

func BenchmarkConfigKeyID(b *testing.B) {
	cfg := benchKeyPair(b).Config()
	b.ReportAllocs()
	for b.Loop() {
		_ = cfg.KeyID()
	}
}

func BenchmarkSealQueryPrepared(b *testing.B) {
	p, err := benchKeyPair(b).Config().Prepare()
	if err != nil {
		b.Fatalf("Prepare: %v", err)
	}
	b.SetBytes(int64(len(benchDNSMessage)))
	b.ReportAllocs()
	for b.Loop() {
		_, _, _ = SealQueryPrepared(benchDNSMessage, &p)
	}
}

func BenchmarkOpenQuery(b *testing.B) {
	kp := benchKeyPair(b)
	ring := NewKeyRing(kp)
	m, _, err := SealQuery(benchDNSMessage, kp.Config())
	if err != nil {
		b.Fatalf("SealQuery: %v", err)
	}
	b.SetBytes(int64(len(benchDNSMessage)))
	b.ReportAllocs()
	for b.Loop() {
		_, _, _ = OpenQuery(m, ring)
	}
}

func BenchmarkSealResponse(b *testing.B) {
	kp := benchKeyPair(b)
	m, _, err := SealQuery(benchDNSMessage, kp.Config())
	if err != nil {
		b.Fatalf("SealQuery: %v", err)
	}
	_, rc, err := OpenQuery(m, NewKeyRing(kp))
	if err != nil {
		b.Fatalf("OpenQuery: %v", err)
	}
	b.SetBytes(int64(len(benchDNSMessage)))
	b.ReportAllocs()
	for b.Loop() {
		_, _ = rc.SealResponse(benchDNSMessage)
	}
}

func BenchmarkOpenResponse(b *testing.B) {
	kp := benchKeyPair(b)
	m, qc, err := SealQuery(benchDNSMessage, kp.Config())
	if err != nil {
		b.Fatalf("SealQuery: %v", err)
	}
	_, rc, err := OpenQuery(m, NewKeyRing(kp))
	if err != nil {
		b.Fatalf("OpenQuery: %v", err)
	}
	resp, err := rc.SealResponse(benchDNSMessage)
	if err != nil {
		b.Fatalf("SealResponse: %v", err)
	}
	b.SetBytes(int64(len(benchDNSMessage)))
	b.ReportAllocs()
	for b.Loop() {
		_, _ = qc.OpenResponse(resp)
	}
}

// BenchmarkExchange is one full oblivious exchange as two peers run it:
// seal + open + seal + open.
func BenchmarkExchange(b *testing.B) {
	kp := benchKeyPair(b)
	ring := NewKeyRing(kp)
	cfg := kp.Config()
	b.SetBytes(int64(len(benchDNSMessage)))
	b.ReportAllocs()
	for b.Loop() {
		m, qc, err := SealQuery(benchDNSMessage, cfg)
		if err != nil {
			b.Fatalf("SealQuery: %v", err)
		}
		_, rc, err := OpenQuery(m, ring)
		if err != nil {
			b.Fatalf("OpenQuery: %v", err)
		}
		resp, err := rc.SealResponse(benchDNSMessage)
		if err != nil {
			b.Fatalf("SealResponse: %v", err)
		}
		if _, err = qc.OpenResponse(resp); err != nil {
			b.Fatalf("OpenResponse: %v", err)
		}
	}
}
