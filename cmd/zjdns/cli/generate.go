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
	// Each entry is one listener; the ODoH rider mounts on the two other
	// HTTP-family listeners (the TLS family is served by the standalone
	// odoh entry below — one TLS-family site), the json rider mounts the
	// JSON API (Google /resolve schema) on the DoH listener, and the
	// dnscrypt entry enables the Anonymized relay with its policy.  The
	// odoh mount below carries EVERY ODoH tunable; paths{} and relay{}
	// are the two policy groups.
	cfg.Server.Listeners = append(cfg.Server.Listeners,
		config.ListenerConfig{
			Proto: config.ProtoHTTPS, Port: config.DefaultHTTPSPort, Path: config.DefaultQueryPath,
			// The DNS-over-HTTPS JSON API: Cloudflare-style — the JSON form
			// is served on this listener's own path (/dns-query) whenever
			// the request declares Accept: application/dns-json.  An extra
			// path (e.g. "/resolve" for Google-style clients) is opt-in
			// through the mount's path.
			Riders: []config.RiderMount{{Name: config.RiderJSON}},
		},
		config.ListenerConfig{Proto: config.ProtoTLS, Port: config.DefaultTLSPort},
		config.ListenerConfig{Proto: config.ProtoQUIC, Port: config.DefaultQUICPort},
		config.ListenerConfig{
			Proto: config.ProtoHTTP3, Port: config.DefaultHTTP3Port, Path: config.DefaultQueryPath,
			Riders: []config.RiderMount{{Name: "odoh", Mode: config.ODoHModeDual}},
		},
		// Standalone ODoH TLS site (dedicated port): every ODoH tunable on
		// one entry — the shape mirrors the rider mounts above.
		config.ListenerConfig{
			Proto: config.ProtoODoH, Port: "10445", Mode: config.ODoHModeDual,
			Paths: &config.ODoHPaths{
				// The family's three endpoints; defaults in parentheses.
				TargetPath:  config.DefaultQueryPath,       // (default /dns-query)
				RelayPath:   config.DefaultODoHRelayPath,   // (default /proxy)
				ConfigsPath: config.DefaultODoHConfigsPath, // (default /.well-known/odohconfigs)
			},
			Relay: &config.RelayPolicy{
				// Relay/dual mode forwarding policy (shared with the
				// anonymized DNSCrypt rider).  An explicit allow entry admits
				// its targets outright — §10.3/CGN ranges included (an allow
				// IS the risk acceptance; deny cannot veto it).  With no
				// allow entry matched, the default posture stays fail-closed:
				// public global unicast only, 443 only.
				Ports: &config.RelayPorts{
					// An explicit 443-443 entry; an empty list compiles to the
					// same 443-only default posture.
					Allow: []config.RelayPort{{Lo: 443, Hi: 443}},
				},
				Addresses: &config.RelayAddresses{
					Deny: []string{"100.64.0.0/10"}, // shapes the default posture
				},
				SkipTLSVerify: false, // ODoH only: skip target cert verification
			},
		},
		config.ListenerConfig{Proto: config.ProtoDTLS, Port: config.DefaultDTLSPort},
		// Standalone JSON API site (dedicated port): the API without an
		// https listener to ride — its path is the listener's own (default
		// /dns-query), Accept: application/dns-json still required.  It may
		// serve beside the rider above.
		config.ListenerConfig{Proto: config.ProtoJSON, Port: "10446", Path: config.DefaultJSONPath},
		config.ListenerConfig{Proto: config.ProtoTLCP, Port: config.DefaultTLCPPort},
		config.ListenerConfig{
			Proto: config.ProtoHTTPTLCP, Port: config.DefaultHTTPTLCPPort, Path: config.DefaultQueryPath,
			Riders: []config.RiderMount{{Name: "odoh", Mode: config.ODoHModeDual}},
		},
		config.ListenerConfig{Proto: config.ProtoDTLCP, Port: config.DefaultDTLCPPort},
		config.ListenerConfig{
			Proto: config.ProtoDNSCrypt, Port: config.DefaultDNSCryptPort,
			Riders: []config.RiderMount{{
				Name: config.RiderAnonymized, Mode: config.ODoHModeDual,
				// Relay other clients' DNSCrypt queries without reading them
				// (draft-denis-dprive-dnscrypt §10.3): targets must be public
				// unicast, and only the ports below are reachable.  Mode
				// "relay" would serve ONLY this role (regular queries are
				// refused — §10.3 gives the relay no decrypting duty).
				Relay: &config.RelayPolicy{
					Ports: &config.RelayPorts{
						Allow: []config.RelayPort{{Lo: 443, Hi: 443}, {Lo: 53, Hi: 53}},
					},
					Addresses: &config.RelayAddresses{
						Deny: []string{"100.64.0.0/10"},
					},
				},
			}},
		},
	)

	cfg.Server.Certificate.Domain = "dns.example.com"
	cfg.Server.Certificate.TLS = config.TLSCertificate{
		SelfSigned: true,
	}
	// The TLCP family mints its own SM2 sign/enc pairs when self_signed —
	// validation refuses tlcp-family listeners without the block (a
	// missing certificate used to leave the listener silently unstarted).
	cfg.Server.Certificate.TLCP = config.TLCPCertificate{
		SelfSigned: true,
	}
	// Example identity key pair.  The private key is PUBLIC — anyone copying
	// this config verbatim publishes a known DNSCrypt signing key and all
	// clients of that server are impersonable.  Generate a fresh pair with
	// `zjdns --generate-config --dnscrypt` before deployment.
	cfg.Server.Certificate.DNSCrypt = config.DNSCryptCertificate{
		PublicKey:  "1A10FA5B04BC9188691C303960080BC93CCE83E7BC922AA5E59C49C34D675074",
		PrivateKey: "34E2546B6F4C1FCE695E0C62DD3D74D39CEA52C70A283E7615EF4B67F82178D51A10FA5B04BC9188691C303960080BC93CCE83E7BC922AA5E59C49C34D675074",
		// Short-term key windows mint every period (default 8h, the
		// reference interval); old windows stay decryptable until their
		// certificates expire.
		KeyRotationPeriod: "8h",
	}
	// The shared ODoH HPKE identity for all three transport families.
	// KeySeed stays empty: a fresh key per boot, clients re-fetch configs
	// automatically.  Rotate the target key weekly; a rotated-out key
	// stays decryptable for a configs-cache lifetime (24h), so clients
	// holding the old blob get answers instead of a 401 refetch.
	cfg.Server.Certificate.ODoH = config.ODoHIdentity{
		KeyRotationPeriod:  "168h",
		KeyRotationOverlap: "24h",
	}

	// KernelRX stays off: NIC driver support is rare (see the startup warning
	// in server.displayExtras); enable only after `ethtool -k` confirms it.
	cfg.Server.Features.KTLS = &config.KTLSSettings{KernelTX: true}
	// One unified state file persists cache entries, latency samples,
	// delegation snapshots and the DNSCrypt identity ("" = memory-only).
	cfg.Server.Features.StateFile = "./zjdns.state"
	// Reverse-proxy header trust is fail-closed: only peers inside
	// trusted_proxies may set CF-Connecting-IP / X-Forwarded-For; everyone
	// else keeps the socket address.  Unset (default) trusts no headers.
	// Non-public addresses keep copy-paste deployments off the public
	// internet — no advertised public IP, no DDoS-amplification surface.
	cfg.Server.TrustedProxies = []string{"10.0.0.254/32"}
	// Deny-only ACL = blacklist model: listed networks/names are refused
	// (REFUSED + EDE 18 Prohibited), everything else passes.  A non-empty
	// allow list would flip the ACL to default-deny allowlist mode.
	cfg.Server.ACL = config.ACLSettings{Deny: []string{"203.0.113.0/24"}}
	cfg.Server.Features.Cache = config.CacheSettings{
		// RFC 8198 aggressive use of DNSSEC-validated NSEC/NXDOMAIN — on by
		// default; explicit here so the knob is visible in the example.
		AggressiveNSEC: new(true),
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
	// DDR advertises this server as the designated resolver for its
	// certificate domain — the IPs are the addresses clients should reach
	// (LAN/ULA here, not loopback, and not a public IP: the example must
	// not hand deployments a publicly reachable DDoS target).  InfoURL is
	// the optional RFC 9606 diagnostic page.
	cfg.Server.Features.DDR = config.DDRSettings{IPv4: "192.168.1.1", IPv6: "fd00::1", InfoURL: "https://dns.example.com/resolver-info"}
	cfg.Server.Features.AddressFamily = "dual"
	cfg.Server.Features.ECS = config.ECSConfig{
		IPv4: "auto", IPv6: "auto",
		IPv4Prefix: int(config.DefaultECSv4Len), IPv6Prefix: int(config.DefaultECSv6Len), // the maximum cacheable prefix per family (RFC 7871 §7.1.1)
	}
	cfg.Server.Features.LatencyProbe = []config.LatencyProbeStep{
		{Protocol: config.ProtoPing, Timeout: int(config.DefaultLatencyProbeTimeout.Milliseconds())},
		{Protocol: config.ProtoTCP, Port: config.DefaultProbePortHTTPS, Timeout: int(config.DefaultLatencyProbeTimeout.Milliseconds())},
		{Protocol: config.ProtoTCP, Port: config.DefaultProbePortHTTP, Timeout: int(config.DefaultLatencyProbeTimeout.Milliseconds())},
		{Protocol: config.ProtoUDP, Port: config.DefaultProbePortDNS, Timeout: int(config.DefaultLatencyProbeTimeout.Milliseconds())},
		{Protocol: config.ProtoHTTP, Port: config.DefaultProbePortHTTP, Timeout: int(config.DefaultLatencyProbeTimeout.Milliseconds())},
		{Protocol: config.ProtoHTTPS, Port: config.DefaultProbePortHTTPS, Timeout: int(config.DefaultLatencyProbeTimeout.Milliseconds())},
		{Protocol: config.ProtoHTTP3, Port: config.DefaultProbePortHTTPS, Timeout: int(config.DefaultLatencyProbeTimeout.Milliseconds())},
	}
	// DNS64 (RFC 6147) AAAA synthesis for IPv6-only / NAT64 networks; the
	// RFC 6052 well-known prefix is the default when prefix is empty.
	cfg.Server.Features.DNS64 = &config.DNS64Config{Prefix: "64:ff9b::/96"}

	// ── upstream ────────────────────────────────────────────────────────────

	// Every address, name and stamp below is a placeholder (RFC 5737
	// TEST-NET-3, RFC 2606 example domains, self-encoded dummy stamps) —
	// the example advertises the config surface, not any real provider.
	cfg.Upstream = []config.UpstreamServer{
		{Address: "203.0.113.1:53", Protocol: config.ProtoTCP, Proxy: "socks5://127.0.0.1:1080"},
		{Address: "203.0.113.2:53", Protocol: config.ProtoUDP},
		{Address: "203.0.113.1:853", Protocol: config.ProtoTLS, ServerName: "dns.example.net"},
		{Address: "203.0.113.2:853", Protocol: config.ProtoQUIC, ServerName: "dns.example.net"},
		// tls_fingerprint: read as a browser to this upstream instead of the
		// full eTLS capability set (the default; the other entries).
		{Address: "https://203.0.113.1:443/dns-query", Protocol: config.ProtoHTTPS, ServerName: "dns.example.net", Match: []string{"corp-net"}, TLSFingerprint: config.TLSFingerprintFirefox},
		// The DoH JSON API upstream: the Cloudflare-style GET (Accept:
		// application/dns-json) on the address URL's path — the same eTLS
		// client stack as https (proxy, fingerprint, pins).
		{Address: "https://dns.google/resolve", Protocol: config.ProtoJSON, ServerName: "dns.google"},
		{Address: "https://203.0.113.2:443/dns-query", Protocol: config.ProtoHTTP3, ServerName: "dns.example.net", Match: []string{"!corp-net"}},
		// DNS stamps — protocol auto-detected by normalizeStamps
		{Address: "sdns://AQAAAAAAAAAAETIwMy4wLjExMy4xMDo4NDQzIBSYrMOavqmgEC-mVdpr50CEzvSvyZkuQ_2uNk7RVt5TGzIuZG5zY3J5cHQtY2VydC5leGFtcGxlLmNvbQ"},
		{Address: "sdns://AgAAAAAAAAAADDIwMy4wLjExMy4xMAAPZG5zLmV4YW1wbGUubmV0Ci9kbnMtcXVlcnkA"},
		// TLCP family (GB/T 38636-2020) and DTLS family (GM/T 0128-2023).
		{Address: "203.0.113.1:853", Protocol: config.ProtoTLCP, ServerName: "dns.example.net"},
		{Address: "https://203.0.113.1:443/dns-query", Protocol: config.ProtoHTTPTLCP, ServerName: "dns.example.net", PrivacyProfile: config.PrivacyProfileOpportunistic, SkipTLSVerify: true},
		{Address: "203.0.113.2:853", Protocol: config.ProtoDTLCP, ServerName: "dns.example.net"},
		{Address: "203.0.113.2:853", Protocol: config.ProtoDTLS, ServerName: "dns.example.net"},
		// Oblivious DoH (RFC 9230): the query is HPKE-sealed for the target;
		// the optional relay forwards it so the target never sees this
		// server's address.  The relay template must carry exactly the
		// targethost and targetpath variables.  odoh3 rides QUIC, odoh-tlcp
		// rides TLCP.
		{Address: "https://odoh.example.com/dns-query", Protocol: config.ProtoODoH, ServerName: "odoh.example.com"},
		{Address: "https://odoh.example.com/dns-query", Protocol: config.ProtoODoHTLCP, ServerName: "odoh.example.com", PrivacyProfile: config.PrivacyProfileOpportunistic, SkipTLSVerify: true},
		{Address: "https://odoh.example.com/dns-query", Protocol: config.ProtoODoH3, ServerName: "odoh.example.com", Relay: "https://odoh-proxy.example.com/proxy{?targethost,targetpath}"},
		// DNSCrypt with explicit fields, anonymized through a relay: the
		// target sees the relay, the relay cannot decrypt.  pq_dnscrypt
		// (default false; true = strict, §11.9 no classical fallback)
		// demands PQ certificates; ephemeral_keys (default true) derives
		// a fresh X25519 key per query.
		{
			Address: "203.0.113.10:8443", Protocol: config.ProtoDNSCrypt, ServerName: "2.dnscrypt-cert.example.com",
			PublicKey: "1498ACC39ABEA9A0102FA655DA6BE74084CEF4AFC9992E43FDAE364ED156DE53",
			Relay:     "203.0.113.7:443", PQDNSCrypt: new(true), EphemeralKeys: new(true),
		},
		{
			Address: "203.0.113.10:8443", Protocol: config.ProtoDNSCryptTCP, ServerName: "2.dnscrypt-cert.example.com",
			PublicKey: "1498ACC39ABEA9A0102FA655DA6BE74084CEF4AFC9992E43FDAE364ED156DE53",
		},
		// The same through stamps: sdns://<dnscrypt-relay>/<dnscrypt-server>
		// is the anonymized pair; protocol is auto-detected.
		{Address: "sdns://gQ8yMDMuMC4xMTMuNzo0NDM/AQAAAAAAAAAAETIwMy4wLjExMy4xMDo4NDQzIBSYrMOavqmgEC-mVdpr50CEzvSvyZkuQ_2uNk7RVt5TGzIuZG5zY3J5cHQtY2VydC5leGFtcGxlLmNvbQ"},
		// Defense mechanisms are per-upstream, an ordered middleware
		// pipeline: poisonguard cross-validates recursive answers;
		// spoofguard/hopguard/capsguard fingerprint UDP responses;
		// splitguard segments TCP; mqtype bundles QTYPEs per RFC 10029;
		// privacy_profile strict keeps PKIX certificate verification (RFC
		// 8310 §6) — skip_tls_verify is only accepted under "opportunistic".
		{
			Address: "203.0.113.10:53", Protocol: config.ProtoUDP,
			Defense: []string{config.DefensePoisonguard, config.DefenseSpoofguard, config.DefenseHopguard, config.DefenseCapsguard},
			MQType:  []uint16{1, 28}, PrivacyProfile: config.PrivacyProfileStrict, SkipCache: true,
		},
		{Address: "203.0.113.10:53", Protocol: config.ProtoTCP, Defense: []string{config.DefenseSplitguard}},
		// Built-in recursion: resolve from the root hints, no upstream.
		{Protocol: config.ProtoRecursive, DNSSECEnforce: new(true)},
		// Fallback upstream: results adopted only after DefaultFallbackTimeout
		// (or when every primary has exited without a result) — EDE 65280
		// marks fallback-served answers, which are never cached.
		{Address: "https://203.0.113.10/dns-query", Protocol: config.ProtoHTTPS, ServerName: "dns.example.net", Fallback: true},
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
