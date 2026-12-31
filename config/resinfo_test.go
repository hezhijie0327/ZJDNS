package config

import (
	"strings"
	"testing"

	"codeberg.org/miekg/dns"
)

// testDDRConfig returns a config that passes shouldEnableDDR: certificate
// domain + IP hint + an encrypted protocol listener.
func testDDRConfig(infoURL string) *ServerConfig {
	cfg := &ServerConfig{
		Server: ServerSettings{
			Certificate: CertificateSettings{Domain: "dns.example.com"},
			Listeners:   []ListenerConfig{{Proto: ProtoTLS, Port: "853"}},
			Features:    FeatureFlags{DDR: DDRSettings{IPv4: "127.0.0.1", InfoURL: infoURL}},
		},
	}
	return cfg
}

// TestAddResolverInfoRecords verifies RFC 9606 RESINFO zone-rule injection:
// with DDR enabled, resolver.arpa gets a RESINFO record with the advertised
// keys, and the optional infourl key appears only when configured.
func TestAddResolverInfoRecords(t *testing.T) {
	cfg := testDDRConfig("https://dns.example.com/help")
	addResolverInfoRecords(cfg, true)

	found := false
	sentinel := false
	for _, rule := range cfg.Zone {
		if rule.Name != "resolver.arpa" {
			continue
		}
		if len(rule.Answer) == 0 {
			// RFC 9462 §6.4 NODATA sentinel — serves authoritative NODATA
			// for every non-RESINFO type.
			sentinel = true
			continue
		}
		if len(rule.Answer) != 1 {
			t.Fatalf("resolver.arpa rule has %d answers, want 1", len(rule.Answer))
		}
		rec := rule.Answer[0]
		if rec.Type != dns.TypeRESINFO {
			t.Errorf("answer type = %d, want RESINFO(261)", rec.Type)
		}
		if rec.Class != dns.ClassINET {
			t.Errorf("answer class = %d, want IN", rec.Class)
		}
		if !strings.Contains(rec.Content, "qnamemin") {
			t.Errorf("content missing qnamemin: %q", rec.Content)
		}
		if !strings.Contains(rec.Content, "exterr=") {
			t.Errorf("content missing exterr: %q", rec.Content)
		}
		if !strings.Contains(rec.Content, `infourl=https://dns.example.com/help`) {
			t.Errorf("content missing infourl: %q", rec.Content)
		}
		found = true
	}
	if !found {
		t.Fatal("resolver.arpa RESINFO rule not injected")
	}
	if !sentinel {
		t.Fatal("resolver.arpa NODATA sentinel rule not injected (RFC 9462 §6.4)")
	}
}

// TestAddResolverInfoRecords_NoInfoURL verifies infourl is omitted when unset.
func TestAddResolverInfoRecords_NoInfoURL(t *testing.T) {
	cfg := testDDRConfig("")
	addResolverInfoRecords(cfg, true)

	for _, rule := range cfg.Zone {
		if rule.Name == "resolver.arpa" {
			if strings.Contains(rule.Answer[0].Content, "infourl=") {
				t.Errorf("infourl must be omitted when unset: %q", rule.Answer[0].Content)
			}
			return
		}
	}
	t.Fatal("resolver.arpa RESINFO rule not injected")
}

// TestAddResolverInfoRecords_DDRDisabled verifies the RFC 9462 §6.1/§6.4
// local-served behavior when the resolver-information feature is disabled:
// no RESINFO records are injected, but the exact name AND every subdomain of
// resolver.arpa get records-less NODATA rules instead of being forwarded
// upstream.
func TestAddResolverInfoRecords_DDRDisabled(t *testing.T) {
	cfg := &ServerConfig{
		Server: ServerSettings{
			Features: FeatureFlags{DDR: DDRSettings{InfoURL: "https://dns.example.com/help"}},
		},
	}
	addResolverInfoRecords(cfg, false)

	sentinel, wildcard := false, false
	for _, rule := range cfg.Zone {
		switch rule.Name {
		case "resolver.arpa":
			if len(rule.Answer) > 0 {
				t.Fatal("RESINFO must not be injected when DDR is disabled")
			}
			sentinel = true
		case wildcardResolverARPA:
			if len(rule.Answer) > 0 {
				t.Fatalf("%s must be a records-less NODATA rule", wildcardResolverARPA)
			}
			wildcard = true
		}
	}
	if !sentinel {
		t.Fatal("resolver.arpa NODATA sentinel rule not injected (RFC 9462 §6.1)")
	}
	if !wildcard {
		t.Fatal("*.resolver.arpa NODATA rule not injected — subdomains would be forwarded upstream (RFC 9462 §6.1)")
	}
}

// TestResinfoKeys_ExterrMatchesEmitted pins RFC 9606 §5 truthfulness: the
// advertised exterr list is exactly the EDE code set the codebase emits
// (grep ExtendedError* emission sites) — no unemitted codes (e.g. the old
// ForgedAnswer(4) — zone blocks emit Blocked(15)), no missing ones (the ACL
// Prohibited(18) was unlisted).
func TestResinfoKeys_ExterrMatchesEmitted(t *testing.T) {
	keys := resinfoKeys(testDDRConfig(""))
	var exterr string
	for _, k := range keys {
		if strings.HasPrefix(k, "exterr=") {
			exterr = k
		}
	}
	if exterr == "" {
		t.Fatal("resinfo keys missing the exterr entry (RFC 9606 §5)")
	}
	// This pins resinfo.go's literal against regression — it is NOT a
	// codebase-wide truthfulness check (deleting an EDE emission site
	// elsewhere would not move it; the advertised list is the table in
	// resinfo.go).
	want := "exterr=0,1,2,3,6,7,8,9,10,11,12,15,18,22,23,26,27,30,65280,65281"
	if exterr != want {
		t.Errorf("exterr = %q, want %q", exterr, want)
	}
}
