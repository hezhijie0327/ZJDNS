package config

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"zjdns/internal/hostresolve"
	"zjdns/internal/log"
	zstamp "zjdns/internal/stamp"
)

// LoadConfig reads, parses, validates, and enriches the configuration from a
// JSON file.  An empty path runs the built-in default configuration through
// the same validation and enrichment, so a file-less instance serves the same
// CH TXT and special-use records as a configured one.
func LoadConfig(configFile string) (*ServerConfig, error) {
	var cfg *ServerConfig
	if configFile == "" {
		cfg = NewDefaultServerConfig()
	} else {
		data, err := os.ReadFile(configFile) //nolint:gosec // G304: config file path from user
		if err != nil {
			return nil, fmt.Errorf("read config: %w", err)
		}
		warnInsecurePerm(configFile, "config file")
		cfg = &ServerConfig{}
		// Unknown keys are a hard error: a typo in a security-relevant block
		// (server.acl, relay.addresses.deny, ...) would otherwise be dropped
		// silently while startup reports success.
		if err := decodeStrict(data, cfg); err != nil {
			return nil, fmt.Errorf("parse config: %w", err)
		}
	}

	if err := validateConfig(cfg); err != nil {
		return nil, fmt.Errorf("validate config: %w", err)
	}

	if err := normalizeStamps(cfg); err != nil {
		return nil, fmt.Errorf("normalize stamps: %w", err)
	}

	ddr := shouldEnableDDR(cfg)
	if ddr {
		addDDRRecords(cfg)
	}
	// RFC 9606 RESINFO / RFC 9462 §6.1 resolver.arpa handling for BOTH
	// configurations: with DDR it publishes the RESINFO records; without it
	// the name and its subdomains become local authoritative NODATA
	// (§6.1 — never forwarded upstream).  The verdict is computed once —
	// re-evaluating it here re-fired ddr.go's startup Warn per call.
	addResolverInfoRecords(cfg, ddr)

	addChaosRecord(cfg)

	log.Debugf("CONFIG: upstream=%d recursive=%t cache_entries_mem=%d cache_entries_disk=%d log_level=%s",
		len(cfg.Upstream), len(cfg.Upstream) == 0,
		cfg.Server.Features.Cache.Entries.Limit.Mem,
		cfg.Server.Features.Cache.Entries.Limit.Disk, cfg.Server.LogLevel)
	log.Infof("CONFIG: configuration loaded successfully")
	return cfg, nil
}

// decodeStrict unmarshals data into v, rejecting unknown object keys.  The
// loader and every custom UnmarshalJSON go through it, so strictness holds
// at every nesting level (a custom unmarshaler takes the sub-value away from
// the outer decoder).  The input must hold exactly one JSON value: Decode
// reads the first and never looks past it, so a second document would carry
// its keys past the gate unseen.
func decodeStrict(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("multiple JSON values")
	}
	return nil
}

// warnInsecurePerm warns when a key-bearing file — the configuration, a TLS
// or TLCP key — is readable by group or other: it may carry SOCKS5 proxy
// credentials or a private key.  Permission bits are not meaningful on
// Windows (every regular file reports 0666), so the check is skipped there.
func warnInsecurePerm(path, what string) {
	if runtime.GOOS == "windows" {
		return
	}
	info, err := os.Stat(path)
	if err != nil {
		return
	}
	if perm := info.Mode().Perm(); perm&GroupOtherPermMask != 0 {
		log.Warnf("CONFIG: %s %s is group/other readable (%04o) — run chmod 600 %s", what, path, perm, path)
	}
}

// NewDefaultServerConfig returns a ServerConfig with sensible defaults.
func NewDefaultServerConfig() *ServerConfig {
	cfg := &ServerConfig{}
	cfg.Server.LogLevel = log.DefaultLevel

	cfg.Server.Listeners = []ListenerConfig{
		{Proto: ProtoUDP, Port: DefaultUDPPort},
		{Proto: ProtoTCP, Port: DefaultTCPPort},
	}

	cfg.Server.Features.ECS = ECSConfig{IPv4: "auto", IPv6: "auto"}

	cfg.Upstream = []UpstreamServer{{Protocol: ProtoRecursive}}

	return cfg
}

// normalizeStamps resolves sdns:// addresses in upstream server configs,
// populating protocol, address, server_name, and public_key from the stamp.
// Servers without an sdns:// address are left unchanged.
func normalizeStamps(cfg *ServerConfig) error {
	for i := range cfg.Upstream {
		if err := resolveStamp(&cfg.Upstream[i], i, "upstreams"); err != nil {
			return err
		}
	}
	return nil
}

// resolveStamp parses an sdns:// stamp and populates missing fields on the
// UpstreamServer.  Non-stamp addresses are left unchanged.
func resolveStamp(server *UpstreamServer, index int, category string) error {
	if !strings.HasPrefix(server.Address, "sdns://") {
		return nil
	}

	relay, s, err := zstamp.ParseRelayTarget(server.Address)
	if err != nil {
		return fmt.Errorf("%s server %d stamp parse failed: %w", category, index, err)
	}
	if s.Proto == zstamp.ProtoDNSCryptRelay || s.Proto == zstamp.ProtoODoHRelay {
		return fmt.Errorf("%s server %d: a relay stamp names no upstream, use sdns://<relay>/<target>", category, index)
	}

	// Protocol: if not explicitly set, infer from stamp.
	stampProto := zstamp.ProtoToConfig(s.Proto)
	if server.Protocol == "" {
		server.Protocol = stampProto
	} else if !protocolMatchesStamp(server.Protocol, s.Proto) {
		return fmt.Errorf(
			"%s server %d: explicit protocol %q does not match stamp protocol %s",
			category, index, server.Protocol, stampProto,
		)
	}

	// Address: the DoH and ODoH target URLs, a host:port for every other
	// protocol — derived by the stamp package, the one site the CLI decoder
	// shares.
	server.Address = s.UpstreamAddr()

	// ServerName: the stamp's provider name minus its port, only if not
	// explicitly set.  The port is part of the provider name for stamps on a
	// non-default port (and Quad9's DoH stamp carries ":443" outright); left
	// in, certificate verification fails against the bare hostname.
	if server.ServerName == "" && s.ProviderName != "" {
		server.ServerName = s.Hostname()
	}

	// draft-denis-dns-stamps §4.3.2: the stamp address is the server's own
	// and the bootstrap list resolves the name — bind the provider name to
	// them, so no upstream dial has to ask the system resolver first (the
	// bootstrap dependency a stamp exists to remove).  Every upstream
	// transport resolves through the shared cache.
	name := s.Hostname()
	if ips := s.Addresses(); name != "" && len(ips) > 0 {
		hostresolve.Default.Pin(name, ips)
		if log.IsDebug() {
			log.Debugf("CONFIG: %s server %d stamp pins %s to %v", category, index, name, ips)
		}
	}

	// Relay stamps ahead of the target: an ODoH relay becomes the relay URI
	// template, a DNSCrypt relay the Anonymized DNSCrypt relay address.
	// A relay whose family does not match the target protocol is a config
	// error — silently dropping it would relay nothing while the config
	// says it does.
	if relay != nil {
		switch {
		case relay.Proto == zstamp.ProtoODoHRelay && s.Proto == zstamp.ProtoODoHTarget:
			if server.Relay == "" {
				server.Relay = relay.BuildODoHRelayTemplate()
			}
		case relay.Proto == zstamp.ProtoDNSCryptRelay && s.Proto == zstamp.ProtoDNSCrypt:
			if server.Relay == "" {
				server.Relay = relay.Address
			}
		default:
			return fmt.Errorf("%s server %d: %s stamp does not apply to a %s target",
				category, index, zstamp.ProtoToConfig(relay.Proto), zstamp.ProtoToConfig(s.Proto))
		}
	}

	// PublicKey: for DNSCrypt, populate from stamp if not explicitly set.
	if s.Proto == zstamp.ProtoDNSCrypt {
		if server.PublicKey == "" && len(s.PublicKey) > 0 {
			server.PublicKey = hex.EncodeToString(s.PublicKey)
		}
	}
	// CertHashes: the DoT/DoQ/DoH certificate pins ride the target stamp —
	// dropping them would leave a pinned upstream with plain WebPKI
	// validation (draft-denis-dns-stamps §6.2.1).
	server.CertHashes = s.Hashes

	return nil
}

// protocolMatchesStamp checks whether the user-specified protocol string is
// compatible with the stamp's protocol ID.
func protocolMatchesStamp(userProto string, stampProto zstamp.ProtoType) bool {
	switch stampProto {
	case zstamp.ProtoPlain:
		return userProto == ProtoUDP || userProto == ProtoTCP
	case zstamp.ProtoDNSCrypt:
		return userProto == ProtoDNSCrypt || userProto == ProtoDNSCryptTCP
	case zstamp.ProtoDOH:
		// Map to ProtoHTTPS: the upstream client dispatches DoH via
		// ExecuteHTTPS under "https" (ProtoHTTP "http" has no dispatch case).
		return userProto == ProtoHTTPS
	case zstamp.ProtoDOT:
		return userProto == ProtoTLS
	case zstamp.ProtoDOQ:
		return userProto == ProtoQUIC
	case zstamp.ProtoODoHTarget:
		// The target is reached over whichever ODoH transport is chosen.
		return userProto == ProtoODoH || userProto == ProtoODoHTLCP || userProto == ProtoODoH3
	default:
		return false
	}
}
