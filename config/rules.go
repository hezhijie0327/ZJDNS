package config

import (
	"net"
)

// ZoneRule defines a DNS zone rule for constructing synthetic responses.
// Matches on (QNAME, QTYPE, QCLASS) and returns ANSWER + AUTHORITY +
// ADDITIONAL + RCODE.  Client filtering uses CIDR match tags.
type ZoneRule struct {
	Name       string       `json:"name,omitzero"`
	File       string       `json:"file,omitzero"`
	Match      []string     `json:"match,omitzero"`
	Rcode      int          `json:"rcode,omitzero"`
	Answer     []ZoneRecord `json:"answer,omitzero"`
	Authority  []ZoneRecord `json:"authority,omitzero"`
	Additional []ZoneRecord `json:"additional,omitzero"`

	// DynamicContent, when set, provides a function that returns TXT record
	// values at query time (e.g. for ZJDNS.stats / ZJDNS.whoami / db clear).
	// The client's source IP is passed for per-client data (whoami).
	DynamicContent func(clientIP net.IP) []string `json:"-"`
}

// ZoneRecord defines a single DNS resource record for zone responses.
// Type and Class are numeric (IANA-registered values), enabling zero-allocation
// lookup and forward compatibility with new DNS types.
type ZoneRecord struct {
	Name    string `json:"name,omitzero"`
	Type    uint16 `json:"type"`
	Class   uint16 `json:"class,omitzero"`
	TTL     uint32 `json:"ttl,omitzero"`
	Content string `json:"content"`
}

// RuleSet defines a tag-bearing rule that can match by client IP (CIDR),
// query domain (suffix), or both. Files contain one entry per line (# comments).
type RuleSet struct {
	Tag  string   `json:"tag"`
	Type string   `json:"type"`
	Rule []string `json:"rule,omitzero"`
	File string   `json:"file,omitzero"`
}
