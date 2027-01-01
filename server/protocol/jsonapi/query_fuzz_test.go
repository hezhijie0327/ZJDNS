package jsonapi

import (
	"net/url"
	"testing"
)

// FuzzJSONAPIQueryParams feeds arbitrary parameter sets to the API's
// request parser (untrusted client bytes → jsonQuery → dns.Msg).  A
// successful parse must build a query message that packs cleanly; every
// rejected input is an error, never a panic.
func FuzzJSONAPIQueryParams(f *testing.F) {
	f.Add("example.com", "A", "1", "true", "1.2.3.0/24", "")
	f.Add("", "0", "", "", "0.0.0.0/0", "application/dns-message")
	f.Add("a\\032b.example.", "TYPE65534", "0", "false", "::ffff:1.2.3.4", "")
	f.Add(".", "65535", "1", "0", "2001:db8::/48", "application/x-javascript")
	f.Add("example.com", "AAAA", "maybe", "yes", "198.51.100.0/24", "")
	f.Fuzz(func(t *testing.T, name, typ, cd, do, ecs, ct string) {
		v := url.Values{
			"name": []string{name}, "type": []string{typ}, "cd": []string{cd},
			"do": []string{do}, "edns_client_subnet": []string{ecs}, "ct": []string{ct},
		}
		q, err := parseRawQuery(v.Encode())
		if err != nil {
			return // rejected parameters are the API's 400 — allowed
		}
		if err := q.message().Pack(); err != nil {
			t.Fatalf("accepted query does not pack (name=%q type=%d): %v", q.name, q.qtype, err)
		}
	})
}
