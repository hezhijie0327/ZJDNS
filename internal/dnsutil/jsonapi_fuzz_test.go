package dnsutil

import (
	"encoding/json"
	"testing"

	"codeberg.org/miekg/dns"
)

// FuzzJSONAPIDocument feeds arbitrary JSON bodies to the JSON API client's
// document decoder (untrusted upstream bytes → dns.Msg).  A successful
// decode is consumer-visible downstream, so it must pack cleanly and carry
// the caller's ID; every failure is an error, never a panic.
func FuzzJSONAPIDocument(f *testing.F) {
	f.Add([]byte(`{"Status":0,"Question":[{"name":"example.com.","type":1}],"Answer":[{"name":"example.com.","type":1,"TTL":300,"data":"192.0.2.1"}]}`))
	f.Add([]byte(`{"Status":2,"Comment":"","Authority":[{"name":"","type":6,"TTL":60,"data":"ns1. host. 1 2 3 4 5"}]}`))
	f.Add([]byte(`{"Status":0,"Question":[{"name":"a\032b.example","type":255}],"Answer":[{"name":"example.com.","type":16,"TTL":1,"data":"unquoted text"}]}`))
	f.Add([]byte(`{"Status":3}`))
	f.Add([]byte(`{"Status":4096,"Answer":[{"name":"example.com.","type":0,"TTL":0,"data":""}]}`))
	f.Add([]byte(`{"Answer":[{"name":"example.com.","type":41,"TTL":0,"data":"\# 4 c0000201"}]}`))
	f.Fuzz(func(t *testing.T, body []byte) {
		var doc jsonAPIDoc
		if err := json.Unmarshal(body, &doc); err != nil {
			return // the bounded decoder rejected it — allowed
		}
		req := new(dns.Msg)
		SetQuestionAny(req, "www.example.com.", dns.TypeA)
		req.ID = 7
		resp, err := doc.message(req)
		if err != nil {
			return // a malformed record is a decode-class failure — allowed
		}
		if resp.ID != req.ID || !resp.Response {
			t.Fatalf("decoded message: id=%d response=%t, want id=7 response=true", resp.ID, resp.Response)
		}
		if err := resp.Pack(); err != nil {
			t.Fatalf("decoded message does not pack: %v", err)
		}
	})
}
