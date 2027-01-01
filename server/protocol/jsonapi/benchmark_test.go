package jsonapi

import (
	"encoding/json"
	"net/netip"
	"net/url"
	"testing"

	"codeberg.org/miekg/dns"
)

// benchValues is the full parameter surface: name, numeric type, cd, do and
// edns_client_subnet — the heaviest parse the request path pays.
func benchValues() url.Values {
	return url.Values{
		"name":               []string{"www.bench.example.com."},
		"type":               []string{"1"},
		"cd":                 []string{"0"},
		"do":                 []string{"1"},
		"edns_client_subnet": []string{"198.51.100.0/24"},
	}
}

// BenchmarkJSONAPIParseQueryMessage covers the request side of the API hot
// path: parameter parsing (name, type, flags, ECS) plus the outbound
// message build.
func BenchmarkJSONAPIParseQueryMessage(b *testing.B) {
	values := benchValues()
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		q, err := parseRawQuery(values.Encode())
		if err != nil {
			b.Fatalf("parseQuery: %v", err)
		}
		_ = q.message()
	}
}

// BenchmarkJSONAPIRenderDocument covers the response side: the JSON
// document build (flags, sections) plus the encoding — a typical positive
// answer with three A records and an SOA authority.
func BenchmarkJSONAPIRenderDocument(b *testing.B) {
	q, err := parseRawQuery(benchValues().Encode())
	if err != nil {
		b.Fatalf("parseQuery: %v", err)
	}
	response := new(dns.Msg)
	response.Response = true
	response.Rcode = dns.RcodeSuccess
	response.RecursionAvailable = true
	response.AuthenticatedData = true
	addr := func(last byte) netip.Addr { return netip.AddrFrom4([4]byte{198, 51, 100, last}) }
	response.Answer = []dns.RR{
		&dns.A{Hdr: dns.Header{Name: "www.bench.example.com.", Class: dns.ClassINET, TTL: 300}, Addr: addr(1)},
		&dns.A{Hdr: dns.Header{Name: "www.bench.example.com.", Class: dns.ClassINET, TTL: 300}, Addr: addr(2)},
		&dns.A{Hdr: dns.Header{Name: "www.bench.example.com.", Class: dns.ClassINET, TTL: 300}, Addr: addr(3)},
	}
	response.Ns = []dns.RR{
		&dns.SOA{Hdr: dns.Header{Name: "bench.example.com.", Class: dns.ClassINET, TTL: 900}, Ns: "ns1.bench.example.com.", Mbox: "host.bench.example.com."},
	}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		doc, err := document(response, q)
		if err != nil {
			b.Fatalf("document: %v", err)
		}
		if _, err := json.Marshal(doc); err != nil {
			b.Fatalf("marshal: %v", err)
		}
	}
}
