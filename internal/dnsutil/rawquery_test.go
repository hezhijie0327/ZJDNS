package dnsutil

import (
	"net/url"
	"testing"
)

const benchQuery = "name=www.example.com.&type=AAAA&cd=false&do=1&edns_client_subnet=198.51.100.0/24&ct=application/dns-json&random_padding=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

func TestRawQueryParamMatchesURLQuery(t *testing.T) {
	cases := []string{
		benchQuery,
		"name=a.b&name=c.d",  // first wins
		"dns=AAEBAA==",       // DoH wire GET
		"name=%41%2E%62",     // escaped key/value — value decodes to A.b
		"nam+x=A.b",          // '+' in a key decodes to a space — no match
		"",                   // empty
		"noequals",           // key without '='
		"%zz=1",              // bad escape in key — skipped
		"a=1&%zz=2&name=ok",  // bad escape mid-stream, later keys still found
		"weird;key=x&name=y", // ';' stays inside the key — no match for it
	}
	for _, raw := range cases {
		values, err := url.ParseQuery(raw)
		if err != nil {
			continue // malformed-input cases get golden assertions below
		}
		for key := range values {
			want := values[key]
			got, gotOK := RawQueryParam(raw, key)
			// The contract is the routing check's: first NON-EMPTY value.
			// A key whose only value is empty (a bare `noequals` segment)
			// is no signal — Get != "" was always the caller's predicate.
			if want[0] == "" {
				if gotOK {
					t.Errorf("RawQueryParam(%q, %q) returned an empty value as a signal", raw, key)
				}
				continue
			}
			if !gotOK || got != want[0] {
				t.Errorf("RawQueryParam(%q, %q) = (%q, %v), url.Values first = (%q, true)", raw, key, got, gotOK, want)
			}
		}
	}
	// A semicolon anywhere in a segment drops the whole segment (ParseQuery
	// rejects it before the '=' split): "a=1;b=2" parses to NOTHING.
	if _, ok := RawQueryParam("a=1;b=2", "a"); ok {
		t.Error("a semicolon-carrying segment must be dropped whole")
	}
	// Malformed segments: url.Query() discards the parse error and keeps the
	// parsed remainder — the scanner skips the bad segment and keeps finding
	// the rest.
	if v, ok := RawQueryParam("a=1&%zz=2&name=ok", "name"); !ok || v != "ok" {
		t.Errorf(`bad-escape segment must not stop the scan: got (%q, %v), want ("ok", true)`, v, ok)
	}
	if v, ok := RawQueryParam("a=1&%zz=2", "a"); !ok || v != "1" {
		t.Errorf(`segment before the bad one must still be found: got (%q, %v), want ("1", true)`, v, ok)
	}
	if _, ok := RawQueryParam("%zz=1", "zz"); ok {
		t.Error("a segment whose key does not decode must be skipped, not matched")
	}
	// The no-match keys across all cases.
	for _, raw := range cases {
		if _, ok := RawQueryParam(raw, "missing"); ok {
			t.Errorf("RawQueryParam(%q, %q) found a phantom value", raw, "missing")
		}
	}
}

func TestRawQueryForEachOrder(t *testing.T) {
	var pairs []string
	RawQueryForEach("b=2&a=1&b=3", func(k, v string) { pairs = append(pairs, k+"="+v) })
	want := []string{"b=2", "a=1", "b=3"}
	if len(pairs) != len(want) {
		t.Fatalf("got %v, want %v", pairs, want)
	}
	for i := range want {
		if pairs[i] != want[i] {
			t.Fatalf("got %v, want %v", pairs, want)
		}
	}
}

func BenchmarkRawQueryParamDNS(b *testing.B) {
	raw := "dns=AAEBAAABAAAAAAABB2V4YW1wbGUDY29tAAAABAECAAAAAQAAAUD___8B&someday=1"
	b.ReportAllocs()
	for b.Loop() {
		if _, ok := RawQueryParam(raw, "dns"); !ok {
			b.Fatal("dns not found")
		}
	}
}

func BenchmarkURLQueryDNS(b *testing.B) {
	raw := "dns=AAEBAAABAAAAAAABB2V4YW1wbGUDY29tAAAABAECAAAAAQAAAUD___8B&someday=1"
	b.ReportAllocs()
	for b.Loop() {
		v, err := url.ParseQuery(raw)
		if err != nil || v.Get("dns") == "" {
			b.Fatal("dns not found")
		}
	}
}
