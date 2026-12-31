package edns

import (
	"zjdns/config"
	"zjdns/internal/ede"

	"codeberg.org/miekg/dns"
)

// EDEZJDNSFallback marks a response served from a fallback upstream
// (config.UpstreamServer.Fallback).  It sits in the IANA-unassigned range
// of the RFC 8914 Extended DNS Errors registry (the 0–24 range is
// IANA-assigned) — ZJDNS private use, never registered.  Downstream ZJDNS
// instances seeing it must not cache the response; the local cache-write
// gate refuses it too.  Canonical value and registry entry:
// internal/ede (every emitted EDE code must be registered there).
const EDEZJDNSFallback = ede.FallbackMark

// FallbackEDEText is the human-readable ExtraText attached to fallback
// responses (RFC 8914 §2 allows arbitrary diagnostic text), prefixed with
// the project name so forks renamed via ldflags identify themselves too.
func FallbackEDEText() string {
	return config.DefaultProjectName + " fallback response"
}

// IsZJDNSNoCacheEDE reports whether the EDE carries a ZJDNS private
// do-not-cache mark.  The cache-write gate and the upstream-receive path
// both refuse these.
func IsZJDNSNoCacheEDE(opt *dns.EDE) bool {
	return opt != nil && opt.InfoCode == EDEZJDNSFallback
}
