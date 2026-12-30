package config

import (
	"fmt"
	"slices"
	"strings"
	"zjdns/internal/log"

	"codeberg.org/miekg/dns"
)

// aggRecord accumulates ALPNs per port during DDR SVCB aggregation:
type aggRecord struct {
	port    string
	alpns   map[string]bool
	dohpath string // best-effort: first HTTP endpoint wins
}

// flatRecord is a sorted, flattened SVCB record ready for content generation.
type flatRecord struct {
	port    string
	alpns   string // comma-separated, sorted
	dohpath string
	http    bool
}

// shouldEnableDDR checks whether DDR advertisement should be generated.
// DDR requires a certificate domain, at least one IPv4 or IPv6 hint, and at
// least one enabled protocol the descriptor table advertises (DDRAlpn).
func shouldEnableDDR(cfg *ServerConfig) bool {
	ddr := cfg.Server.Features.DDR
	if cfg.Server.Certificate.Domain == "" || (ddr.IPv4 == "" && ddr.IPv6 == "") {
		return false
	}
	for i := range cfg.Server.Listeners {
		d, ok := Protocol(cfg.Server.Listeners[i].Proto)
		if ok && len(d.DDRAlpn) > 0 {
			return true
		}
	}
	// A deployment whose only listeners advertise no ALPN (DTLS/DTLCP/TLCP
	// alone) silently loses DDR — say so once at startup instead.
	log.Warnf("CONFIG: DDR requested but no listener advertises an RFC 9461 §4.1 ALPN (dot/doq/h2/h3) — no DDR records published")
	return false
}

// addDDRRecords generates SVCB zone rules for RFC 9462 Discovery of Designated
// Resolvers.  It creates one SVCB record per unique port, aggregating ALPNs
// from all protocols that share the same port.
//
// Protocol → ALPN mapping (RFC 9461 §4.1 — "dot" is DoT over TCP):
//
//	HTTPS → h2,  HTTP3 → h3  (http-tlcp advertises nothing)
//	TLS → dot,   QUIC → doq
//
// The UDP-family secure transports (DTLS, DTLCP) and the TLCP TCP listener
// advertise nothing: no registered ALPN covers them, and a "dot" record on
// their ports would attract standard-TLS clients that cannot connect.
func addDDRRecords(cfg *ServerConfig) {
	ddr := cfg.Server.Features.DDR
	domain := strings.TrimSuffix(cfg.Server.Certificate.Domain, ".")

	if strings.ContainsAny(domain, " \"") || strings.ContainsAny(ddr.IPv4, " \"") || strings.ContainsAny(ddr.IPv6, " \"") {
		log.Warnf("CONFIG: DDR domain/IP contains unsafe characters, DDR records will not be added")
		return
	}
	if domain == "" {
		log.Warnf("CONFIG: DDR domain is empty, DDR records will not be added")
		return
	}

	normalizeEndpoint := func(ep string) string {
		if ep == "" {
			ep = DefaultQueryPath
		}
		if !strings.HasPrefix(ep, "/") {
			ep = "/" + ep
		}
		return ep
	}

	// Zone equivalents.
	zoneDirectRecords := make([]ZoneRecord, 0, 2)
	if ddr.IPv4 != "" {
		zoneDirectRecords = append(zoneDirectRecords, ZoneRecord{Type: dns.TypeA, Content: ddr.IPv4})
	}
	if ddr.IPv6 != "" {
		zoneDirectRecords = append(zoneDirectRecords, ZoneRecord{Type: dns.TypeAAAA, Content: ddr.IPv6})
	}
	if len(zoneDirectRecords) > 0 {
		cfg.Zone = append(cfg.Zone, ZoneRule{Name: domain, Answer: zoneDirectRecords})
	}

	ddrNames := []string{"_dns.resolver.arpa", "_dns." + domain}
	if udp := cfg.Listener(ProtoUDP); udp != nil && udp.Port != DefaultUDPPort {
		ddrNames = append(ddrNames, "_"+udp.Port+"._dns."+domain)
	}
	// (The resolver.arpa NODATA rule is added in addResolverInfoRecords,
	// AFTER the RESINFO rules — a same-name sentinel here would make
	// hasZoneRule skip the RESINFO records entirely.)

	// Build SVCB records for all enabled advertised protocols: the
	// descriptor table carries each protocol's DDR ALPN (NextProtos and
	// DDRAlpn differ — DoH negotiates h2+http/1.1, advertises h2).  Each
	// unique port gets one record; ALPNs are aggregated from all protocols
	// that share the same port.
	byPort := make(map[string]*aggRecord)

	for i := range cfg.Server.Listeners {
		l := &cfg.Server.Listeners[i]
		d, ok := Protocol(l.Proto)
		if !ok || len(d.DDRAlpn) == 0 {
			continue
		}
		port := l.Port
		if port == "" {
			port = d.DefaultPort
		}
		r, ok := byPort[port]
		if !ok {
			r = &aggRecord{port: port, alpns: make(map[string]bool)}
			byPort[port] = r
		}
		for _, alpn := range d.DDRAlpn {
			r.alpns[alpn] = true
		}
		// HTTP-based protocols advertise dohpath — that is exactly the
		// h2/h3 ALPN set.  One SVCB record per port carries ONE dohpath
		// (RFC 9462 §4), so endpoints with diverging paths on the same port
		// can only advertise the first — the operator must hear which one.
		if slices.Contains(d.DDRAlpn, "h2") || slices.Contains(d.DDRAlpn, "h3") {
			ep := normalizeEndpoint(l.Path)
			if r.dohpath == "" {
				r.dohpath = ep
			} else if r.dohpath != ep {
				log.Warnf("CONFIG: DDR port %s aggregates HTTP endpoints with different paths (%s, %s) — the SVCB dohpath advertises %s only (RFC 9462 §4)", port, r.dohpath, ep, r.dohpath)
			}
		}
	}

	// Sort records: HTTP-based first (those with dohpath), then stream-based,
	// each group ordered by port for determinism.
	var records []flatRecord
	for _, r := range byPort {
		alpnList := make([]string, 0, len(r.alpns))
		for a := range r.alpns {
			alpnList = append(alpnList, a)
		}
		slices.Sort(alpnList)
		records = append(records, flatRecord{
			port:    r.port,
			alpns:   strings.Join(alpnList, ","),
			dohpath: r.dohpath,
			http:    r.dohpath != "",
		})
	}
	slices.SortStableFunc(records, func(a, b flatRecord) int {
		if a.http != b.http {
			if a.http {
				return -1
			}
			return 1
		}
		switch {
		case a.port < b.port:
			return -1
		case a.port > b.port:
			return 1
		default:
			return 0
		}
	})

	zoneServiceRecords := make([]ZoneRecord, 0, len(records))
	// RFC 9462 §4: ServiceMode SVCB responses for _dns.resolver.arpa MUST
	// NOT use "." or "resolver.arpa" as the TargetName — the resolver's own
	// hostname (the certificate domain) is used instead.
	for priority, r := range records {
		var content string
		if r.dohpath != "" {
			content = fmt.Sprintf("%d %s alpn=%s port=%s dohpath=\"%s{?dns}\"",
				priority+1, domain, r.alpns, r.port, r.dohpath)
		} else {
			content = fmt.Sprintf("%d %s alpn=%s port=%s",
				priority+1, domain, r.alpns, r.port)
		}
		zoneServiceRecords = append(zoneServiceRecords, ZoneRecord{Type: dns.TypeSVCB, Content: content})
	}

	var zoneAdditional []ZoneRecord
	if ddr.IPv4 != "" {
		for i := range zoneServiceRecords {
			zoneServiceRecords[i].Content += " ipv4hint=" + ddr.IPv4
		}
		zoneAdditional = append(zoneAdditional, ZoneRecord{Name: domain, Type: dns.TypeA, Content: ddr.IPv4})
	}
	if ddr.IPv6 != "" {
		for i := range zoneServiceRecords {
			zoneServiceRecords[i].Content += " ipv6hint=" + ddr.IPv6
		}
		zoneAdditional = append(zoneAdditional, ZoneRecord{Name: domain, Type: dns.TypeAAAA, Content: ddr.IPv6})
	}

	for _, name := range ddrNames {
		cfg.Zone = append(cfg.Zone, ZoneRule{Name: name, Answer: zoneServiceRecords, Additional: zoneAdditional})
	}

	var ipInfo string
	switch {
	case ddr.IPv4 != "" && ddr.IPv6 != "":
		ipInfo = fmt.Sprintf("IPv4=%s IPv6=%s", ddr.IPv4, ddr.IPv6)
	case ddr.IPv4 != "":
		ipInfo = "IPv4=" + ddr.IPv4
	default:
		ipInfo = "IPv6=" + ddr.IPv6
	}
	log.Infof("CONFIG: DDR enabled for domain %s (%s, records: %d)",
		domain, ipInfo, len(zoneServiceRecords))
}
