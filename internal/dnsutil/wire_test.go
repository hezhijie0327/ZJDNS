package dnsutil

import (
	"bytes"
	"net/netip"
	"strconv"
	"testing"

	"codeberg.org/miekg/dns"
	"github.com/klauspost/compress/zstd"
)

// packedResponse builds a representative cached-response wire: multi-record
// A answer with a CNAME chain — the shapes that clear the 256B compression
// threshold in cache/entries.go.
func packedResponse(t *testing.T) []byte {
	t.Helper()
	m := new(dns.Msg)
	m.Response = true
	m.RecursionDesired = true
	m.RecursionAvailable = true
	m.Question = []dns.RR{&dns.A{Hdr: dns.Header{Name: "www.example.com.", Class: dns.ClassINET}}}
	m.Answer = append(m.Answer,
		&dns.CNAME{Hdr: dns.Header{Name: "www.example.com.", Class: dns.ClassINET, TTL: 300}, Target: "edge.example.net."},
		&dns.A{Hdr: dns.Header{Name: "edge.example.net.", Class: dns.ClassINET, TTL: 300}, Addr: netip.MustParseAddr("192.0.2.1")},
	)
	for i := range 6 {
		m.Answer = append(m.Answer, &dns.A{
			Hdr:  dns.Header{Name: "edge.example.net.", Class: dns.ClassINET, TTL: 300},
			Addr: netip.MustParseAddr("192.0.2." + strconv.Itoa(i+2)),
		})
	}
	// Distinct-owner MX/NS records — name compression gives repeated owners
	// away for free, so varied names are what actually fatten a cached wire.
	for i := range 4 {
		m.Answer = append(m.Answer, &dns.MX{
			Hdr:        dns.Header{Name: "mail.example.com.", Class: dns.ClassINET, TTL: 300},
			Preference: uint16(10 * (i + 1)),
			Mx:         "mx" + strconv.Itoa(i+1) + ".mail.example.net.",
		})
	}
	for i := range 3 {
		m.Ns = append(m.Ns, &dns.NS{
			Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 3600},
			Ns:  "ns" + strconv.Itoa(i+1) + ".gtm.example-svc.net.",
		})
	}
	if err := m.Pack(); err != nil {
		t.Fatal(err)
	}
	return m.Data
}

func TestCompressDecompressRoundTrip(t *testing.T) {
	wire := packedResponse(t)
	if len(wire) <= 256 {
		t.Fatalf("test wire %dB does not clear the compression threshold", len(wire))
	}
	comp := Compress(wire)
	if len(comp) >= len(wire) {
		t.Fatalf("dictionary compression did not shrink wire: %d -> %d", len(wire), len(comp))
	}
	back, err := Decompress(comp, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(back, wire) {
		t.Fatal("roundtrip mismatch")
	}
}

// TestDecompressNoDictFrame guards the upgrade path: frames written by
// versions before the dictionary was adopted (no dictID) must stay readable
// through the dict-configured decoder — old spill files survive upgrades.
func TestDecompressNoDictFrame(t *testing.T) {
	wire := packedResponse(t)
	enc, err := zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedDefault))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = enc.Close() }()
	comp := enc.EncodeAll(wire, nil)

	back, err := Decompress(comp, nil)
	if err != nil {
		t.Fatalf("no-dict frame rejected by dict decoder: %v", err)
	}
	if !bytes.Equal(back, wire) {
		t.Fatal("no-dict frame roundtrip mismatch")
	}
}

// BenchmarkCompressDNSWire pins the dictionary-compressed cost and ratio on
// a realistic packed response (the corpus shape wire_dict.bin was trained
// for).  This is the recipe for regenerating the dictionary: pack
// representative >256B response wires into corpus/*.bin, then
// `zstd --train corpus/*.bin --maxdict=16K -o wire_dict.bin`.
func BenchmarkCompressDNSWire(b *testing.B) {
	m := new(dns.Msg)
	m.Response = true
	m.RecursionAvailable = true
	m.Question = []dns.RR{&dns.A{Hdr: dns.Header{Name: "www.example.com.", Class: dns.ClassINET}}}
	m.Answer = append(m.Answer, &dns.CNAME{Hdr: dns.Header{Name: "www.example.com.", Class: dns.ClassINET, TTL: 300}, Target: "edge.example.net."})
	for i := range 8 {
		m.Answer = append(m.Answer, &dns.A{
			Hdr:  dns.Header{Name: "edge.example.net.", Class: dns.ClassINET, TTL: 300},
			Addr: netip.MustParseAddr("192.0.2." + strconv.Itoa(i+1)),
		})
	}
	if err := m.Pack(); err != nil {
		b.Fatal(err)
	}
	wire := m.Data
	comp := Compress(wire)
	b.ReportMetric(float64(len(comp))/float64(len(wire)), "ratio")
	b.ResetTimer()
	for b.Loop() {
		_ = Compress(wire)
	}
}

// BenchmarkDecompressDNSWire measures the cache-hit path: dict-compressed
// wire back to raw.
func BenchmarkDecompressDNSWire(b *testing.B) {
	m := new(dns.Msg)
	m.Response = true
	m.RecursionAvailable = true
	m.Question = []dns.RR{&dns.A{Hdr: dns.Header{Name: "www.example.com.", Class: dns.ClassINET}}}
	m.Answer = append(m.Answer, &dns.CNAME{Hdr: dns.Header{Name: "www.example.com.", Class: dns.ClassINET, TTL: 300}, Target: "edge.example.net."})
	for i := range 8 {
		m.Answer = append(m.Answer, &dns.A{
			Hdr:  dns.Header{Name: "edge.example.net.", Class: dns.ClassINET, TTL: 300},
			Addr: netip.MustParseAddr("192.0.2." + strconv.Itoa(i+1)),
		})
	}
	if err := m.Pack(); err != nil {
		b.Fatal(err)
	}
	comp := Compress(m.Data)
	dst := make([]byte, 0, 1024)
	b.ResetTimer()
	for b.Loop() {
		_, _ = Decompress(comp, dst)
	}
}
