package tls

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"testing"
	"time"
	"zjdns/config"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// jsonAPICapture is what the mock JSON API endpoint saw.
type jsonAPICapture struct {
	path   string
	query  url.Values
	accept string
}

// TestExecuteJSONAPI pins the JSON API upstream line: the Cloudflare-style
// GET (name / type, cd / do when set, edns_client_subnet from the query's
// ECS) with Accept: application/dns-json on the address URL's own path, the
// decoded document round-tripping into a response message (flags, sections
// — an A, a quoted TXT, an RFC 3597 generic — and the query's ID restored),
// and a DNS failure served as a response (Status 2), not an error.
func TestExecuteJSONAPI(t *testing.T) {
	capCh := make(chan jsonAPICapture, 4)
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capCh <- jsonAPICapture{path: r.URL.Path, query: r.URL.Query(), accept: r.Header.Get("Accept")}
		w.Header().Set("Content-Type", config.MimeTypeDNSJSON)
		if name := r.URL.Query().Get("name"); name == "fail.example." {
			_, _ = w.Write([]byte(`{"Status":2,"TC":false,"RD":true,"RA":true,"AD":false,"CD":false,` +
				`"Question":[{"name":"fail.example.","type":1}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"Status":0,"TC":false,"RD":true,"RA":true,"AD":true,"CD":false,` +
			`"Question":[{"name":"example.com.","type":1}],` +
			`"Answer":[` +
			`{"name":"example.com.","type":1,"TTL":300,"data":"192.0.2.1"},` +
			`{"name":"example.com.","type":16,"TTL":60,"data":"\"v=spf1 -all\""},` +
			`{"name":"example.com.","type":16,"TTL":60,"data":"raw text - all"},` +
			`{"name":"example.com.","type":65534,"TTL":30,"data":"\\# 4 c0000201"}],` +
			`"Authority":[]}`))
	}))
	defer upstream.Close()

	base := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{ForceAttemptHTTP2: true}}
	c := New(base, base, nil, nil, nil, nil, nil, nil, 5*time.Second)
	server := &config.UpstreamServer{
		Address:       upstream.URL + "/resolve",
		Protocol:      config.ProtoJSON,
		SkipTLSVerify: true,
	}

	msg := dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)
	msg.CheckingDisabled = true
	msg.Security = true
	msg.Pseudo = append(msg.Pseudo, &dns.SUBNET{Family: 1, Netmask: 24, Address: netip.MustParseAddr("198.51.100.0")})
	resp, err := c.ExecuteJSONAPI(context.Background(), msg, server)
	if err != nil {
		t.Fatalf("ExecuteJSONAPI: %v", err)
	}
	got := <-capCh
	if got.path != "/resolve" {
		t.Errorf("request path = %q, want the address URL's path /resolve", got.path)
	}
	if got.accept != config.MimeTypeDNSJSON {
		t.Errorf("Accept = %q, want %q", got.accept, config.MimeTypeDNSJSON)
	}
	for param, want := range map[string]string{
		"name":               "example.com.",
		"type":               "1",
		"cd":                 "1",
		"do":                 "1",
		"edns_client_subnet": "198.51.100.0/24",
	} {
		if v := got.query.Get(param); v != want {
			t.Errorf("query %s = %q, want %q", param, v, want)
		}
	}

	if resp.ID != msg.ID || !resp.Response || resp.Opcode != dns.OpcodeQuery {
		t.Errorf("header: id=%d/%d response=%t opcode=%d", resp.ID, msg.ID, resp.Response, resp.Opcode)
	}
	if resp.Rcode != dns.RcodeSuccess || !resp.RecursionDesired || !resp.RecursionAvailable || !resp.AuthenticatedData || resp.Truncated {
		t.Errorf("flags: rcode=%d rd=%t ra=%t ad=%t tc=%t", resp.Rcode, resp.RecursionDesired, resp.RecursionAvailable, resp.AuthenticatedData, resp.Truncated)
	}
	if len(resp.Question) != 1 || resp.Question[0].Header().Name != "example.com." || dns.RRToType(resp.Question[0]) != dns.TypeA {
		t.Errorf("question = %+v", resp.Question)
	}
	if len(resp.Answer) != 4 {
		t.Fatalf("answer records = %d, want 4: %+v", len(resp.Answer), resp.Answer)
	}
	a, ok := resp.Answer[0].(*dns.A)
	if !ok || a.Addr.String() != "192.0.2.1" || a.Header().TTL != 300 {
		t.Errorf("A record = %#v", resp.Answer[0])
	}
	txt, ok := resp.Answer[1].(*dns.TXT)
	if !ok || len(txt.Txt) != 1 || txt.Txt[0] != "v=spf1 -all" || txt.Header().TTL != 60 {
		t.Errorf("TXT record = %#v", resp.Answer[1])
	}
	// Google's raw (unquoted) TXT text is one character-string — not split
	// on spaces.
	rawTxt, ok := resp.Answer[2].(*dns.TXT)
	if !ok || len(rawTxt.Txt) != 1 || rawTxt.Txt[0] != "raw text - all" {
		t.Errorf("raw TXT record = %#v", resp.Answer[2])
	}
	gen, ok := resp.Answer[3].(*dns.RFC3597)
	if !ok || dns.RRToType(gen) != 65534 || gen.Header().TTL != 30 {
		t.Errorf("generic record = %#v", resp.Answer[3])
	}

	// A DNS failure is a response (Status 2), not a transport error.
	fail := dnsutil.SetQuestion(new(dns.Msg), "fail.example.", dns.TypeA)
	resp, err = c.ExecuteJSONAPI(context.Background(), fail, server)
	if err != nil {
		t.Fatalf("ExecuteJSONAPI(fail): %v", err)
	}
	if resp.Rcode != dns.RcodeServerFailure || len(resp.Answer) != 0 {
		t.Errorf("failure response: rcode=%d answers=%d, want SERVFAIL with no answer", resp.Rcode, len(resp.Answer))
	}
}

// TestExecuteJSONAPIAgeHeader pins the Age→TTL arithmetic (the RFC 8484 §5.1
// analogue in ExecuteJSONAPI): the subtraction clamps at zero, and a value
// outside the uint32 DNS-TTL domain is a malformed header the client ignores
// — never a silently truncated modulus (2^32+100 must not act as 100).
func TestExecuteJSONAPIAgeHeader(t *testing.T) {
	tests := []struct {
		name     string
		age      string
		wantTTLs []uint32
	}{
		{"reduces and clamps", "50", []uint32{250, 10, 0}},
		{"zero is a no-op", "0", []uint32{300, 60, 30}},
		{"negative rejected", "-5", []uint32{300, 60, 30}},
		{"out of uint32 range rejected", "4294967396", []uint32{300, 60, 30}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", config.MimeTypeDNSJSON)
				if tc.age != "" {
					w.Header().Set("Age", tc.age)
				}
				_, _ = w.Write([]byte(`{"Status":0,"TC":false,"RD":true,"RA":true,"AD":false,"CD":false,` +
					`"Question":[{"name":"example.com.","type":1}],` +
					`"Answer":[` +
					`{"name":"example.com.","type":1,"TTL":300,"data":"192.0.2.1"},` +
					`{"name":"example.com.","type":16,"TTL":60,"data":"\"v=spf1 -all\""},` +
					`{"name":"example.com.","type":65534,"TTL":30,"data":"\\# 4 c0000201"}]}`))
			}))
			defer upstream.Close()
			base := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{ForceAttemptHTTP2: true}}
			c := New(base, base, nil, nil, nil, nil, nil, nil, 5*time.Second)
			resp, err := c.ExecuteJSONAPI(context.Background(), dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA),
				&config.UpstreamServer{Address: upstream.URL + "/dns-query", Protocol: config.ProtoJSON, SkipTLSVerify: true})
			if err != nil {
				t.Fatalf("ExecuteJSONAPI: %v", err)
			}
			if len(resp.Answer) != len(tc.wantTTLs) {
				t.Fatalf("answer records = %d, want %d", len(resp.Answer), len(tc.wantTTLs))
			}
			for i, want := range tc.wantTTLs {
				if got := resp.Answer[i].Header().TTL; got != want {
					t.Errorf("Age %q: answer[%d] TTL = %d, want %d", tc.age, i, got, want)
				}
			}
		})
	}
}

// TestExecuteJSONAPILowercaseTypeMnemonics pins the real-provider quirk:
// Google answers RRSIG with a lowercase TypeCovered ("a 13 2 …") and the
// fork's parser wants uppercase — the record still decodes, the signature
// bytes stay intact, and NSEC bitmaps (already uppercase but normalized the
// same way) survive.
func TestExecuteJSONAPILowercaseTypeMnemonics(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", config.MimeTypeDNSJSON)
		_, _ = w.Write([]byte(`{"Status":0,"TC":false,"RD":true,"RA":true,"AD":true,"CD":false,` +
			`"Question":[{"name":"example.com.","type":1}],` +
			`"Answer":[` +
			`{"name":"example.com.","type":1,"TTL":300,"data":"192.0.2.1"},` +
			`{"name":"example.com.","type":46,"TTL":300,"data":"a 13 2 300 1798620814 1798440814 34505 example.com. kMcNz8xZVU5RJdjvwwxG+2r8aS5KJTeamFvNCX8sA+qX0sp+G0moTbHGPPUun73pokT4Ggru6x79ZNI7yIHPzg=="}],` +
			`"Authority":[` +
			`{"name":"nxdomain.example.com.","type":47,"TTL":1800,"data":"\\000.nxdomain.example.com. rrsig nsec type48"}]}`))
	}))
	defer upstream.Close()
	base := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{ForceAttemptHTTP2: true}}
	c := New(base, base, nil, nil, nil, nil, nil, nil, 5*time.Second)
	resp, err := c.ExecuteJSONAPI(context.Background(), dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA),
		&config.UpstreamServer{Address: upstream.URL + "/dns-query", Protocol: config.ProtoJSON, SkipTLSVerify: true})
	if err != nil {
		t.Fatalf("ExecuteJSONAPI: %v", err)
	}
	if len(resp.Answer) != 2 || len(resp.Ns) != 1 {
		t.Fatalf("sections: answer=%d authority=%d, want 2/1", len(resp.Answer), len(resp.Ns))
	}
	sig, ok := resp.Answer[1].(*dns.RRSIG)
	if !ok || sig.TypeCovered != dns.TypeA || sig.Algorithm != 13 || sig.Signature == "" {
		t.Errorf("RRSIG record = %#v", resp.Answer[1])
	}
	// The NSEC next-domain's `\000` escape decodes to the raw NUL octet the
	// fork's names hold (packing the four characters would break the RRSIG).
	nsec, ok := resp.Ns[0].(*dns.NSEC)
	if !ok || nsec.NextDomain != "\x00.nxdomain.example.com." || len(nsec.TypeBitMap) != 3 ||
		nsec.TypeBitMap[0] != dns.TypeRRSIG || nsec.TypeBitMap[1] != dns.TypeNSEC || nsec.TypeBitMap[2] != 48 {
		t.Errorf("NSEC record = %#v", resp.Ns[0])
	}
}

// TestExecuteJSONAPICloudflareNames pins Cloudflare's name conventions: no
// trailing dot on question and record names, and the root owner rendered as
// "" (Google uses ".").  The parsed response must carry FQDNs so the
// boundary check compares equal to the query.
func TestExecuteJSONAPICloudflareNames(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", config.MimeTypeDNSJSON)
		_, _ = w.Write([]byte(`{"Status":0,"TC":false,"RD":true,"RA":true,"AD":true,"CD":false,` +
			`"Question":[{"name":"example.com","type":1}],` +
			`"Answer":[{"name":"example.com","type":1,"TTL":300,"data":"192.0.2.1"}],` +
			`"Authority":[{"name":"","type":48,"TTL":3600,"data":"256 3 8 AwEAAcorNxNc9t0ue1ZenPjVMRujlQ2YLBJ0pR/4XMjHby9vr03cRxFSKnWpxeg5PL384D9VeqdS1bjrGyTsHtoagzI3NiXFd8sjHMOnZxu5pp/+UBIg7tasYgVMMdUiM1Yu/c+t30d1Qw/v6NYLNnOnywTu6HuUh7Y1sZRq/GZcrxLENXHQoyKpOrOr8R3+qd6wK69IKB80ZBZtkX9rdEqKJk+yYXjEZzZ0zkAFthmNgCreAoU9PVlU66dyOsaLjf3wKUlUm9SNOKs+tK6LuSmRbK6+1T/tPaRaMBSEuv2G6vXfnJ1uyMbGvtpRn/YDcvTjrp6DzE6XyF44QdwJ3oKx4ek="}]}`))
	}))
	defer upstream.Close()
	base := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{ForceAttemptHTTP2: true}}
	c := New(base, base, nil, nil, nil, nil, nil, nil, 5*time.Second)
	resp, err := c.ExecuteJSONAPI(context.Background(), dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA),
		&config.UpstreamServer{Address: upstream.URL + "/dns-query", Protocol: config.ProtoJSON, SkipTLSVerify: true})
	if err != nil {
		t.Fatalf("ExecuteJSONAPI: %v", err)
	}
	if len(resp.Question) != 1 || resp.Question[0].Header().Name != "example.com." {
		t.Errorf("question = %+v, want FQDN example.com.", resp.Question)
	}
	if len(resp.Answer) != 1 || resp.Answer[0].Header().Name != "example.com." {
		t.Errorf("answer = %+v, want owner example.com.", resp.Answer)
	}
	if len(resp.Ns) != 1 || resp.Ns[0].Header().Name != "." || dns.RRToType(resp.Ns[0]) != dns.TypeDNSKEY {
		t.Errorf("authority = %+v, want the root DNSKEY owned by \".\"", resp.Ns)
	}
}

// TestExecuteJSONAPIRejects pins the HTTP envelope failures: a non-200
// status and a foreign content type are errors, not empty responses.
func TestExecuteJSONAPIRejects(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("name") == "html.example." {
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<html>"))
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer upstream.Close()
	base := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{ForceAttemptHTTP2: true}}
	c := New(base, base, nil, nil, nil, nil, nil, nil, 5*time.Second)
	server := &config.UpstreamServer{Address: upstream.URL + "/dns-query", Protocol: config.ProtoJSON, SkipTLSVerify: true}

	if _, err := c.ExecuteJSONAPI(context.Background(), dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA), server); err == nil {
		t.Error("HTTP 500 must fail the exchange")
	}
	html := dnsutil.SetQuestion(new(dns.Msg), "html.example.", dns.TypeA)
	if _, err := c.ExecuteJSONAPI(context.Background(), html, server); err == nil {
		t.Error("a text/html body must fail the exchange")
	}
}
