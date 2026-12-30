// Upstream-server validation: per-server protocol/address/defense checks,
// match-rule references, the relay/ODoH policy and privacy-profile keys, the
// TLS ClientHello profile scope, and RFC 10029 MQTYPE bundle validation.

package config

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"

	zdnsutil "zjdns/internal/dnsutil"
	zstamp "zjdns/internal/stamp"

	"codeberg.org/miekg/dns"
)

// odohProtocols are the ODoH transports — the only upstream protocols a
// relay URI template applies to.
var odohProtocols = map[string]bool{ProtoODoH: true, ProtoODoHTLCP: true, ProtoODoH3: true}

// tlsFingerprintProtocols names the upstream protocols whose handshake runs
// the eTLS client — the ClientHello profile is stamped onto eTLSClientConfig
// only (DoT, DoH, the ODoH TLS hop).  QUIC/HTTP3 ride the stdlib hello, TLCP
// and DTLS their own stacks, so a profile on those protocols would be parsed
// but silently dropped.
var tlsFingerprintProtocols = map[string]bool{
	ProtoTLS:   true,
	ProtoHTTPS: true,
	ProtoJSON:  true,
	ProtoODoH:  true,
}

// clientCertTLSProtocols names the upstream protocols that present a single
// client certificate (the standard TLS family — eTLS, the stdlib QUIC
// handshake and pion DTLS each take one identity pair).
var clientCertTLSProtocols = map[string]bool{
	ProtoTLS:   true,
	ProtoQUIC:  true,
	ProtoHTTPS: true,
	ProtoJSON:  true,
	ProtoJSON3: true,
	ProtoHTTP3: true,
	ProtoDTLS:  true,
	ProtoODoH:  true,
	ProtoODoH3: true,
}

// clientCertTLCPProtocols names the upstream protocols that present the
// GB/T 38636 dual client certificate (sign + enc pair) — the TLCP
// CertificateVerify signs over the encryption certificate, so the stack
// demands both (§6.4.5.9).
var clientCertTLCPProtocols = map[string]bool{
	ProtoTLCP:     true,
	ProtoHTTPTLCP: true,
	ProtoJSONTLCP: true,
	ProtoODoHTLCP: true,
	ProtoDTLCP:    true,
}

func validateUpstreamServers(cfg *ServerConfig, rulesetTags map[string]bool) error {
	validProtocols := map[string]bool{
		// Built-in recursive
		ProtoRecursive: true,

		// Plain DNS
		ProtoUDP: true,
		ProtoTCP: true,

		// TLS-based
		ProtoTLS:   true,
		ProtoQUIC:  true,
		ProtoHTTPS: true,
		ProtoJSON:  true,
		ProtoJSON3: true,
		ProtoHTTP3: true,
		ProtoDTLS:  true,
		ProtoODoH:  true,
		ProtoODoH3: true,

		// DNSCrypt
		ProtoDNSCrypt:    true,
		ProtoDNSCryptTCP: true,

		// TLCP-based (GB/T 38636-2020)
		ProtoTLCP:     true,
		ProtoHTTPTLCP: true,
		ProtoJSONTLCP: true,
		ProtoODoHTLCP: true,

		// DTLS-based (GM/T 0128-2023)
		ProtoDTLCP: true,
	}

	for i := range cfg.Upstream {
		server := &cfg.Upstream[i]
		protocol := strings.ToLower(server.Protocol)
		if server.Protocol != "" && !validProtocols[protocol] {
			return fmt.Errorf("upstream server %d protocol invalid: %s", i, server.Protocol)
		}
		// Every runtime consumer keys the RAW string — the transport line
		// registry, IsSecureProtocol, the fingerprint table — so a
		// case-variant that passed the check above would fail every query.
		// Store the canonical form.
		server.Protocol = protocol

		if !server.IsRecursive() {
			// Stamp addresses are parsed during normalization — the raw
			// sdns:// string is not a valid host:port or URL.
			if !strings.HasPrefix(server.Address, "sdns://") {
				switch protocol {
				case ProtoHTTPS, ProtoJSON, ProtoJSON3, ProtoHTTP3, ProtoHTTPTLCP, ProtoJSONTLCP, ProtoODoH, ProtoODoHTLCP, ProtoODoH3:
					// URL-form addresses.  net.SplitHostPort is useless
					// here (it happily splits "http://host/path" into host
					// "http"), so parse the URL form directly: an https
					// URL with a host is required — any other scheme
					// silently bypasses the custom DialTLSContext and
					// queries in plaintext, and scheme-less forms dial
					// ':443'.
					u, err := url.Parse(server.Address)
					if err != nil || u.Scheme != "https" || u.Host == "" {
						return fmt.Errorf("upstream server %d address invalid for %s: %q (must be an https URL)", i, protocol, server.Address)
					}
				default:
					if _, _, err := net.SplitHostPort(server.Address); err != nil {
						return fmt.Errorf("upstream server %d address invalid: %w", i, err)
					}
				}
			}
		}
		// DNSCrypt-specific checks for stamp-free configs.
		if (protocol == ProtoDNSCrypt || protocol == ProtoDNSCryptTCP) && !strings.HasPrefix(server.Address, "sdns://") {
			if server.ServerName == "" {
				return fmt.Errorf("upstream server %d using dnscrypt requires server_name (provider name)", i)
			}
			if server.PublicKey == "" {
				return fmt.Errorf("upstream server %d using dnscrypt requires public_key", i)
			}
		}

		// Generic server_name requirement for encrypted transports.
		if IsSecureProtocol(protocol) && server.ServerName == "" && !strings.HasPrefix(server.Address, "sdns://") {
			return fmt.Errorf("upstream server %d using %s requires server_name", i, server.Protocol)
		}

		// RFC 8310 privacy profiles.  Strict (the default, §6) keeps PKIX
		// certificate validation; only an explicit "opportunistic" (§5)
		// admits skip_tls_verify.  The profile is an enum: a typo must fail
		// here instead of quietly behaving as opportunistic.  DNSCrypt has
		// its own key infrastructure and never consults this.
		opportunistic := server.PrivacyProfile == PrivacyProfileOpportunistic
		switch server.PrivacyProfile {
		case "", PrivacyProfileStrict, PrivacyProfileOpportunistic:
		default:
			return fmt.Errorf("upstream server %d: privacy_profile must be %q or %q, got %q", i, PrivacyProfileStrict, PrivacyProfileOpportunistic, server.PrivacyProfile)
		}
		if IsSecureProtocol(protocol) && server.SkipTLSVerify && !opportunistic &&
			protocol != ProtoDNSCrypt && protocol != ProtoDNSCryptTCP {
			return fmt.Errorf("upstream server %d: skip_tls_verify requires privacy_profile=%q (RFC 8310 §5)", i, PrivacyProfileOpportunistic)
		}

		if server.Proxy != "" {
			u, err := url.Parse(server.Proxy)
			if err != nil {
				return fmt.Errorf("upstream server %d proxy URL invalid: %w", i, err)
			}
			if u.Scheme != ProtoSOCKS5 {
				return fmt.Errorf("upstream server %d proxy scheme must be %s (got %q)", i, ProtoSOCKS5, u.Scheme)
			}
			if u.Hostname() == "" {
				return fmt.Errorf("upstream server %d proxy host required", i)
			}
			if p := u.Port(); p != "" {
				if port, err := strconv.Atoi(p); err != nil || port < 1 || port > MaxPortNumber {
					return fmt.Errorf("upstream server %d proxy port invalid: %s", i, p)
				}
			}
		}

		for _, matchTag := range server.Match {
			cleanTag := strings.TrimPrefix(matchTag, "!")
			if !rulesetTags[cleanTag] {
				return fmt.Errorf("upstream server %d: match tag '%s' not found", i, cleanTag)
			}
		}

		// One shared relay field, two protocol families with different
		// shapes: the anonymized DNSCrypt relay address (draft §10.2) for
		// dnscrypt/dnscrypt-tcp, the ODoH relay URI template (RFC 9230
		// §4.1) for the odoh family.
		if server.Relay != "" {
			switch {
			case protocol == ProtoDNSCrypt || protocol == ProtoDNSCryptTCP:
				if err := validateAnonymizedRelay(server.Relay); err != nil {
					return fmt.Errorf("upstream server %d: relay invalid: %w", i, err)
				}
			case odohProtocols[protocol]:
				if err := validateODoHRelayTemplate(server.Relay); err != nil {
					return fmt.Errorf("upstream server %d: relay invalid: %w", i, err)
				}
			default:
				return fmt.Errorf("upstream server %d: relay is only valid for %s/%s and the ODoH protocols", i, ProtoDNSCrypt, ProtoDNSCryptTCP)
			}
		}

		if err := validateDefense(server); err != nil {
			return fmt.Errorf("upstream server %d: %w", i, err)
		}

		if err := validateMQType(server); err != nil {
			return fmt.Errorf("upstream server %d: %w", i, err)
		}

		if err := validateTLSFingerprint(server); err != nil {
			return fmt.Errorf("upstream server %d: %w", i, err)
		}

		if err := validateClientCert(server); err != nil {
			return fmt.Errorf("upstream server %d: %w", i, err)
		}
	}

	// Fallback upstreams are only meaningful alongside at least one primary:
	// an all-fallback list has nothing to fall back FROM, and every response
	// would carry the uncacheable fallback EDE.
	hasFallback, hasPrimary := false, false
	for i := range cfg.Upstream {
		if cfg.Upstream[i].Fallback {
			hasFallback = true
		} else {
			hasPrimary = true
		}
	}
	if hasFallback && !hasPrimary {
		return errors.New("upstream: fallback servers require at least one non-fallback upstream")
	}
	return nil
}

// validateODoHRelayTemplate checks an RFC 9230 §4.1 relay URI template: an
// https URL whose template group(s) contain exactly the targethost and
// targetpath variables, once each, and nothing else.
func validateODoHRelayTemplate(tmpl string) error {
	u, err := url.Parse(tmpl)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return errors.New("must be an https URL with a host")
	}
	var names []string
	rest := tmpl
	for {
		open := strings.Index(rest, "{")
		if open < 0 {
			break
		}
		end := strings.Index(rest[open:], "}")
		if end < 0 {
			return errors.New("unclosed template group")
		}
		for v := range strings.SplitSeq(rest[open+1:open+end], ",") {
			names = append(names, strings.TrimPrefix(v, "?"))
		}
		rest = rest[open+end+1:]
	}
	sorted := append([]string(nil), names...)
	slices.Sort(sorted)
	if !slices.Equal(sorted, []string{"targethost", "targetpath"}) {
		return errors.New(`template must contain exactly the "targethost" and "targetpath" variables`)
	}
	return nil
}

// validateAnonymizedRelay checks an Anonymized DNSCrypt relay address:
// "host:port" / "IP:port", or an sdns:// DNSCrypt-relay stamp.
func validateAnonymizedRelay(relay string) error {
	if strings.HasPrefix(relay, "sdns://") {
		stamp, err := zstamp.Parse(relay)
		if err != nil {
			return err
		}
		if stamp.Proto != zstamp.ProtoDNSCryptRelay {
			return errors.New("stamp is not a DNSCrypt relay (proto 0x81)")
		}
		return nil
	}
	host, port, err := net.SplitHostPort(relay)
	if err != nil {
		return errors.New("must be host:port or an sdns:// relay stamp")
	}
	if host == "" {
		return errors.New("empty host")
	}
	if p, pErr := strconv.ParseUint(port, 10, 16); pErr != nil || p == 0 {
		return errors.New("port out of range")
	}
	return nil
}

// validateDefense validates an upstream's ordered defense pipeline: every
// name must be a known Defense* constant and must not repeat.
func validateDefense(server *UpstreamServer) error {
	known := map[string]bool{
		DefensePoisonguard: true,
		DefenseSpoofguard:  true,
		DefenseSplitguard:  true,
		DefenseHopguard:    true,
		DefenseCapsguard:   true,
	}
	seen := make(map[string]bool, len(server.Defense))
	for _, name := range server.Defense {
		if !known[name] {
			return fmt.Errorf("defense: unknown name %q", name)
		}
		if seen[name] {
			return fmt.Errorf("defense: duplicate name %q", name)
		}
		seen[name] = true
	}
	return nil
}

// validateMQType validates an upstream's RFC 10029 MQTYPE-Query list: every
// value must be a registered data RRTYPE (RFC 6895 §3.1), unique, and within
// the RFC 10029 §4 QTx cap.
func validateMQType(server *UpstreamServer) error {
	if len(server.MQType) == 0 {
		return nil
	}
	if len(server.MQType) > DefaultMQTypeMaxQTx {
		return fmt.Errorf("at most %d types allowed (RFC 10029 §4), got %d", DefaultMQTypeMaxQTx, len(server.MQType))
	}
	seen := make(map[uint16]struct{}, len(server.MQType))
	for _, qt := range server.MQType {
		if dns.TypeToString[qt] == "" {
			return fmt.Errorf("unknown QTYPE %d", qt)
		}
		if _, meta := MQTypeMetaTypes[qt]; meta {
			return fmt.Errorf("QTYPE %d (%s) is a Meta/QTYPE and must not appear in the list (RFC 6895 §3.1)", qt, dns.TypeToString[qt])
		}
		if _, dup := seen[qt]; dup {
			return fmt.Errorf("duplicate QTYPE %d", qt)
		}
		seen[qt] = struct{}{}
	}
	return nil
}

// validateTLSFingerprint checks an upstream's TLS ClientHello profile name
// against the TLSFingerprint* constants (empty is the default, all) and
// scopes the key to the eTLS handshake family — the same scoping Relay
// applies to its own protocol-specific key.
func validateTLSFingerprint(server *UpstreamServer) error {
	switch server.TLSFingerprint {
	case "":
		return nil
	case TLSFingerprintAll, TLSFingerprintFirefox, TLSFingerprintChrome,
		TLSFingerprintEdge, TLSFingerprintSafari, TLSFingerprintGo:
	default:
		return fmt.Errorf("tls_fingerprint: unknown profile %q", server.TLSFingerprint)
	}
	if !tlsFingerprintProtocols[server.Protocol] {
		return fmt.Errorf("tls_fingerprint is only valid for %s/%s/%s/%s upstreams (protocol %q sends the stdlib or its own handshake)",
			ProtoTLS, ProtoHTTPS, ProtoJSON, ProtoODoH, server.Protocol)
	}
	return nil
}

// validateClientCert checks the outbound mTLS client-certificate block
// (RFC 8446 §4.3.2/§4.4.2; GB/T 38636-2020 §6.4.5.5 for the dual form):
// the protocol family selects which pair applies, the fields must be
// complete, and the referenced files must exist.
func validateClientCert(server *UpstreamServer) error {
	cc := server.ClientCert
	if cc == nil {
		return nil
	}
	protocol := strings.ToLower(server.Protocol)
	switch {
	case clientCertTLSProtocols[protocol]:
		if cc.SignCertFile != "" || cc.SignKeyFile != "" || cc.EncCertFile != "" || cc.EncKeyFile != "" {
			return errors.New("client_cert: sign_cert_file/sign_key_file/enc_cert_file/enc_key_file are only valid for TLCP-family upstreams")
		}
		if cc.CertFile == "" || cc.KeyFile == "" {
			return errors.New("client_cert.cert_file and client_cert.key_file must be configured together")
		}
		for _, f := range []string{cc.CertFile, cc.KeyFile} {
			if !zdnsutil.IsValidFilePath(f) {
				return fmt.Errorf("client_cert file not found: %s", f)
			}
		}
	case clientCertTLCPProtocols[protocol]:
		if cc.CertFile != "" || cc.KeyFile != "" {
			return errors.New("client_cert: cert_file/key_file are only valid for standard-TLS-family upstreams — a TLCP upstream presents the sign/enc pair (GB/T 38636 §6.4.5.7)")
		}
		if cc.SignCertFile == "" || cc.SignKeyFile == "" || cc.EncCertFile == "" || cc.EncKeyFile == "" {
			return errors.New("client_cert: TLCP upstreams require sign_cert_file, sign_key_file, enc_cert_file and enc_key_file together")
		}
		for _, f := range []string{cc.SignCertFile, cc.SignKeyFile, cc.EncCertFile, cc.EncKeyFile} {
			if !zdnsutil.IsValidFilePath(f) {
				return fmt.Errorf("client_cert file not found: %s", f)
			}
		}
	default:
		return fmt.Errorf("client_cert is only valid for TLS-family and TLCP-family upstreams (protocol %q)", server.Protocol)
	}
	return nil
}
