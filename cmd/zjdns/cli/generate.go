package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"zjdns/config"
	"zjdns/dnscert"
	"zjdns/internal/log"

	"codeberg.org/miekg/dns"
)

// generateExampleConfig returns a complete example configuration as indented JSON.
func generateExampleConfig() (string, error) {
	cfg := config.NewDefaultServerConfig()

	// ── server ──────────────────────────────────────────────────────────────

	cfg.Server.Pprof = config.DefaultPprofPort
	cfg.Server.LogLevel = log.DefaultLevel

	// The example advertises every protocol using RFC standard ports with
	// shared-port multiplexing: TCP 443 (DoH+HTTPoverTLCP+DNSCrypt),
	// TCP 853 (DoT+DoT/TLCP), UDP 443 (DoH3), UDP 853 (DoQ+DTLS+DTLCP).
	cfg.Server.Protocol.TLS = config.DefaultTLSPort
	cfg.Server.Protocol.QUIC = config.DefaultQUICPort
	cfg.Server.Protocol.HTTPS = config.HTTPSEndpoint{Port: config.DefaultHTTPSPort, Endpoint: config.DefaultQueryPath}
	cfg.Server.Protocol.HTTP3 = config.HTTPSEndpoint{Port: config.DefaultHTTP3Port, Endpoint: config.DefaultQueryPath}
	cfg.Server.Protocol.DTLS = config.DefaultDTLSPort
	cfg.Server.Protocol.DNSCrypt = config.DefaultDNSCryptPort
	cfg.Server.Protocol.TLCP = config.DefaultTLCPPort
	cfg.Server.Protocol.HTTPTLCP = config.HTTPSEndpoint{Port: config.DefaultHTTPTLCPPort, Endpoint: config.DefaultQueryPath}
	cfg.Server.Protocol.DTLCP = config.DefaultDTLCPPort
	// oDoH rides the DoH listeners configured on its port (443 here: HTTPS
	// on TCP, HTTP-over-TLCP on TCP, HTTP3 on UDP); mode is "target"
	// (default), "relay", or "dual".  KeySeed stays empty: a fresh key per
	// boot, clients re-fetch configs automatically.
	cfg.Server.Protocol.ODOH = config.ODoHSettings{
		Port: config.DefaultHTTPSPort, TargetPath: config.DefaultQueryPath, RelayPath: config.DefaultODoHRelayPath, ConfigsPath: config.DefaultODoHConfigsPath, Mode: config.ODoHModeDual,
		// Rotate the target key weekly; a rotated-out key stays
		// decryptable for a configs-cache lifetime (24h), so clients
		// holding the old blob get answers instead of a 401 refetch.
		KeyRotationPeriod:  "168h",
		KeyRotationOverlap: "24h",
	}

	cfg.Server.Certificate.Domain = "dns.example.com"
	cfg.Server.Certificate.TLS = config.TLSCertificate{
		SelfSigned: true,
	}
	// Example identity key pair.  The private key is PUBLIC — anyone copying
	// this config verbatim publishes a known DNSCrypt signing key and all
	// clients of that server are impersonable.  Generate a fresh pair with
	// `zjdns --generate-config --dnscrypt` before deployment.
	cfg.Server.Certificate.DNSCrypt = config.DNSCryptCertificate{
		PublicKey:  "1A10FA5B04BC9188691C303960080BC93CCE83E7BC922AA5E59C49C34D675074",
		PrivateKey: "34E2546B6F4C1FCE695E0C62DD3D74D39CEA52C70A283E7615EF4B67F82178D51A10FA5B04BC9188691C303960080BC93CCE83E7BC922AA5E59C49C34D675074",
		Anonymized: &config.Anonymized{
			// Relay other clients' DNSCrypt queries without reading them
			// (draft-denis-dprive-dnscrypt §10.3): targets must be public
			// unicast, and only the ports below are reachable.  The block's
			// presence is the enable switch.
			AllowedPorts:          []uint16{443, 53},
			AllowNonReservedPorts: false,
			BlacklistedIPs:        []string{"100.64.0.0/10"},
			AllowPrivateTargets:   false, // lab opt-in: also allow private/loopback targets
		},
		// Short-term key windows mint every period (default 8h, the
		// reference interval); old windows stay decryptable until their
		// certificates expire.
		KeyRotationPeriod: "8h",
	}

	cfg.Server.Features.KTLS = &config.KTLSSettings{KernelTX: true}
	// One unified state file persists cache entries, latency samples,
	// delegation snapshots and the DNSCrypt identity ("" = memory-only).
	cfg.Server.Features.StateFile = "./zjdns.state"
	cfg.Server.Features.Cache = config.CacheSettings{
		Entries: config.CacheStoreSettings{
			Limit: config.LimitSettings{
				Mem:  config.DefaultMaxCacheEntries,
				Disk: config.DefaultSpillCacheEntries,
			},
			PreferStale: true,
		},
		Latency: config.CacheStoreSettings{
			Limit: config.LimitSettings{
				Mem:  config.DefaultMaxLatencyEntries,
				Disk: config.DefaultSpillLatencyEntries,
			},
		},
		Delegation: config.CacheStoreSettings{
			Limit: config.LimitSettings{
				Mem:  config.DefaultMaxDelegationEntries,
				Disk: config.DefaultSpillDelegationEntries,
			},
		},
	}
	cfg.Server.Features.DDR = config.DDRSettings{IPv4: "127.0.0.1", IPv6: "::1"}
	cfg.Server.Features.AddressFamily = "dual"
	cfg.Server.Features.DNSSECEnforce = true
	cfg.Server.Features.ECS = config.ECSConfig{IPv4: "auto", IPv6: "auto"}
	cfg.Server.Features.LatencyProbe = []config.LatencyProbeStep{
		{Protocol: config.ProtoPing, Timeout: int(config.DefaultLatencyProbeTimeout.Milliseconds())},
		{Protocol: config.ProtoTCP, Port: config.DefaultProbePortHTTPS, Timeout: int(config.DefaultLatencyProbeTimeout.Milliseconds())},
		{Protocol: config.ProtoTCP, Port: config.DefaultProbePortHTTP, Timeout: int(config.DefaultLatencyProbeTimeout.Milliseconds())},
		{Protocol: config.ProtoUDP, Port: config.DefaultProbePortDNS, Timeout: int(config.DefaultLatencyProbeTimeout.Milliseconds())},
		{Protocol: config.ProtoHTTP, Port: config.DefaultProbePortHTTP, Timeout: int(config.DefaultLatencyProbeTimeout.Milliseconds())},
		{Protocol: config.ProtoHTTPS, Port: config.DefaultProbePortHTTPS, Timeout: int(config.DefaultLatencyProbeTimeout.Milliseconds())},
		{Protocol: config.ProtoHTTP3, Port: config.DefaultProbePortHTTPS, Timeout: int(config.DefaultLatencyProbeTimeout.Milliseconds())},
	}

	// ── upstream ────────────────────────────────────────────────────────────

	cfg.Upstream = []config.UpstreamServer{
		{Address: "223.5.5.5:53", Protocol: config.ProtoTCP, Proxy: "socks5://127.0.0.1:1080"},
		{Address: "223.6.6.6:53", Protocol: config.ProtoUDP},
		{Address: "223.5.5.5:853", Protocol: config.ProtoTLS, ServerName: "dns.alidns.com"},
		{Address: "223.6.6.6:853", Protocol: config.ProtoQUIC, ServerName: "dns.alidns.com", SkipTLSVerify: true},
		{Address: "https://223.5.5.5:443/dns-query", Protocol: config.ProtoHTTPS, ServerName: "dns.alidns.com", Match: []string{"corp-net"}},
		{Address: "https://223.6.6.6:443/dns-query", Protocol: config.ProtoHTTP3, ServerName: "dns.alidns.com", Match: []string{"!corp-net"}},
		// DNS stamps — protocol auto-detected by normalizeStamps
		{Address: "sdns://AQMAAAAAAAAADDkuOS45Ljk6ODQ0MyBnyEe4yHWM0SAkVUO-dWdG3zTfHYTAC4xHA2jfgh2GPhkyLmRuc2NyeXB0LWNlcnQucXVhZDkubmV0"},
		{Address: "sdns://AgMAAAAAAAAABzkuOS45LjkgKhX11qy258CQGt5Ou8dDsszUiQMrRuFkLwaTaDABJYoSZG5zOS5xdWFkOS5uZXQ6NDQzCi9kbnMtcXVlcnk"},
		// TLCP family (GB/T 38636-2020) and DTLS family (GM/T 0128-2023).
		{Address: "223.5.5.5:853", Protocol: config.ProtoTLCP, ServerName: "dns.alidns.com"},
		{Address: "https://223.5.5.5:443/dns-query", Protocol: config.ProtoHTTPTLCP, ServerName: "dns.alidns.com"},
		{Address: "223.6.6.6:853", Protocol: config.ProtoDTLCP, ServerName: "dns.alidns.com"},
		{Address: "223.6.6.6:853", Protocol: config.ProtoDTLS, ServerName: "dns.alidns.com"},
		// Oblivious DoH (RFC 9230): the query is HPKE-sealed for the target;
		// the optional relay forwards it so the target never sees this
		// server's address.  The relay template must carry exactly the
		// targethost and targetpath variables.  odoh3 rides QUIC, odoh-tlcp
		// rides TLCP.
		{Address: "https://odoh.example.com/dns-query", Protocol: config.ProtoODOH, ServerName: "odoh.example.com"},
		{Address: "https://odoh.example.com/dns-query", Protocol: config.ProtoODOHTLCP, ServerName: "odoh.example.com"},
		{Address: "https://odoh.example.com/dns-query", Protocol: config.ProtoODOH3, ServerName: "odoh.example.com", Relay: "https://odoh-proxy.example.com/proxy{?targethost,targetpath}"},
		// DNSCrypt with explicit fields, anonymized through a relay: the
		// target sees the relay, the relay cannot decrypt.  pqdnscrypt
		// (default false; true = strict, §11.9 no classical fallback)
		// demands PQ certificates; ephemeral_keys (default true) derives
		// a fresh X25519 key per query.
		{
			Address: "203.0.113.10:8443", Protocol: config.ProtoDNSCrypt, ServerName: "2.dnscrypt-cert.example.com",
			PublicKey:       "1498ACC39ABEA9A0102FA655DA6BE74084CEF4AFC9992E43FDAE364ED156DE53",
			AnonymizedRelay: "203.0.113.7:443", PQDNSCrypt: new(true), EphemeralKeys: new(true),
		},
		{
			Address: "203.0.113.10:8443", Protocol: config.ProtoDNSCryptTCP, ServerName: "2.dnscrypt-cert.example.com",
			PublicKey: "1498ACC39ABEA9A0102FA655DA6BE74084CEF4AFC9992E43FDAE364ED156DE53",
		},
		// The same through stamps: sdns://<dnscrypt-relay>/<dnscrypt-server>
		// is the anonymized pair; protocol is auto-detected.
		{Address: "sdns://gQ8yMDMuMC4xMTMuNzo0NDM/AQMAAAAAAAAADDkuOS45Ljk6ODQ0MyBnyEe4yHWM0SAkVUO-dWdG3zTfHYTAC4xHA2jfgh2GPhkyLmRuc2NyeXB0LWNlcnQucXVhZDkubmV0"},
		// Defense mechanisms are per-upstream: poisonguard cross-validates
		// recursive answers; spoofguard/hopguard/capsguard fingerprint UDP
		// responses; splitguard segments TCP; mqtype bundles QTYPEs per
		// RFC 10029; privacy_profile relaxes certificate checking.
		{
			Address: "9.9.9.9:53", Protocol: config.ProtoUDP, Poisonguard: true, Spoofguard: true, HopGuard: true, CapsGuard: true,
			MQType: []uint16{1, 28}, PrivacyProfile: "strict", SkipCache: true,
		},
		{Address: "9.9.9.9:53", Protocol: config.ProtoTCP, Splitguard: true},
		// Built-in recursion: resolve from the root hints, no upstream.
		{Protocol: config.ProtoRecursive},
		// Fallback upstream: results adopted only after DefaultFallbackTimeout
		// (or when every primary has exited without a result) — EDE 65280
		// marks fallback-served answers, which are never cached.
		{Address: "https://1.1.1.1/dns-query", Protocol: config.ProtoHTTPS, ServerName: "one.one.one.one", Fallback: true},
	}

	// ── zone / ruleset ──────────────────────────────────────────────────────

	cfg.Zone = []config.ZoneRule{
		{Match: []string{"gateway"}}, // bypass: gateway-tagged clients skip zone entirely
		{Name: "blocked.com", Rcode: dns.RcodeNameError},
		{Name: "static.example.com", Answer: []config.ZoneRecord{
			{Type: dns.TypeA, TTL: 300, Content: "10.0.0.1"},
			{Type: dns.TypeAAAA, TTL: 3600, Content: "::1"},
		}},
		{
			Name: "*.cdn.example.com", Match: []string{"corp-net", "!guest"},
			Answer: []config.ZoneRecord{{Type: dns.TypeA, TTL: 300, Content: "10.0.0.1"}},
		},
		{
			Name:       "example.com",
			Answer:     []config.ZoneRecord{{Type: dns.TypeA, TTL: 300, Content: "10.0.0.1"}},
			Authority:  []config.ZoneRecord{{Type: dns.TypeSOA, TTL: 3600, Content: "ns1.example.com. admin.example.com. 1 3600 900 86400 3600"}},
			Additional: []config.ZoneRecord{{Type: dns.TypeA, Name: "ns1.example.com", TTL: 3600, Content: "10.0.0.2"}},
		},
	}

	cfg.RuleSet = []config.RuleSet{
		{Type: "ip", Rule: []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}, Tag: "corp-net"},
		{Type: "ip", Rule: []string{"0.0.0.0/0"}, Tag: "guest"},
		{Type: "ip", Rule: []string{"10.0.0.1/32"}, Tag: "gateway"},
	}

	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return "", fmt.Errorf("marshal example config: %w", err)
	}
	// Re-emit through a decoded tree: encoding/json writes map keys sorted
	// at every object level, so the example stays diff-stable regardless of
	// struct field order.  UseNumber keeps numeric literals byte-identical
	// across the round trip.
	var tree any
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(&tree); err != nil {
		return "", fmt.Errorf("sort example config: %w", err)
	}
	sorted, err := json.MarshalIndent(tree, "", "  ")
	if err != nil {
		return "", fmt.Errorf("sort example config: %w", err)
	}
	return string(sorted), nil
}

// generateDNSCryptConfig wraps the server/dnscrypt config generator for CLI use.
func generateDNSCryptConfig(provider, addr string) (string, error) {
	return dnscert.GenerateDNSCryptConfig(provider, addr)
}
