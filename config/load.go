package config

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"zjdns/internal/log"
	zstamp "zjdns/internal/stamp"
)

// LoadConfig reads, parses, validates, and enriches the configuration from a
// JSON file.
func LoadConfig(configFile string) (*ServerConfig, error) {
	if configFile == "" {
		return NewDefaultServerConfig(), nil
	}

	data, err := os.ReadFile(configFile) //nolint:gosec // G304: config file path from user
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	// Warn if config file has group/other read permissions — it may contain
	// SOCKS5 proxy credentials and other sensitive values.
	if info, err := os.Stat(configFile); err == nil {
		if info.Mode().Perm()&GroupOtherPermMask != 0 {
			log.Warnf("CONFIG: config file has insecure permissions (%04o). Consider 'chmod 600 %s'",
				info.Mode().Perm(), configFile)
		}
	}

	cfg := &ServerConfig{}
	if err := json.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}

	if err := validateConfig(cfg); err != nil {
		return nil, fmt.Errorf("validate config: %w", err)
	}

	if err := normalizeStamps(cfg); err != nil {
		return nil, fmt.Errorf("normalize stamps: %w", err)
	}

	if shouldEnableDDR(cfg) {
		addDDRRecords(cfg)
	}
	// RFC 9606 RESINFO / RFC 9462 §6.1 resolver.arpa handling for BOTH
	// configurations: with DDR it publishes the RESINFO records; without it
	// the name and its subdomains become local authoritative NODATA
	// (§6.1 — never forwarded upstream).
	addResolverInfoRecords(cfg)

	addChaosRecord(cfg)

	log.Debugf("CONFIG: upstream=%d recursive=%t dnssec_enforce=%t cache_entries_mem=%d cache_entries_disk=%d log_level=%s",
		len(cfg.Upstream), len(cfg.Upstream) == 0,
		cfg.Server.Features.DNSSECEnforce,
		cfg.Server.Features.Cache.Entries.Limit.Mem,
		cfg.Server.Features.Cache.Entries.Limit.Disk, cfg.Server.LogLevel)
	log.Infof("CONFIG: configuration loaded successfully")
	return cfg, nil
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
	cfg.Server.Features.DNSSECEnforce = true

	cfg.Upstream = []UpstreamServer{{Protocol: ProtoRecursive}}

	return cfg
}

// normalizeStamps resolves sdns:// addresses in upstream server configs,
// populating protocol, address, server_name, and public_key from the stamp.
// Servers without an sdns:// address are left unchanged.
func normalizeStamps(cfg *ServerConfig) error {
	for i := range cfg.Upstream {
		if err := resolveStamp(&cfg.Upstream[i], i, "upstream"); err != nil {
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

	// Address: for DoH and ODoH targets, reconstruct the full URL from
	// stamp fields.
	switch s.Proto {
	case zstamp.ProtoDOH:
		server.Address = s.BuildDoHURL()
	case zstamp.ProtoODoHTarget:
		// An ODoH target stamp names no address: the provider name is the
		// URL host.
		server.Address = s.BuildODoHURL()
	default:
		server.Address = s.Address
	}

	// ServerName: the stamp's provider name minus its port, only if not
	// explicitly set.  The port is part of the provider name for stamps on a
	// non-default port (and Quad9's DoH stamp carries ":443" outright); left
	// in, certificate verification fails against the bare hostname.
	if server.ServerName == "" && s.ProviderName != "" {
		server.ServerName = s.Hostname()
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
			if server.AnonymizedRelay == "" {
				server.AnonymizedRelay = relay.Address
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
		// The target is reached over whichever oDoH transport is chosen.
		return userProto == ProtoODOH || userProto == ProtoODOHTLCP || userProto == ProtoODOH3
	default:
		return false
	}
}
