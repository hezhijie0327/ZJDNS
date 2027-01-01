// Package jsonapi provides the DNS-over-HTTPS JSON API — the `json` rider:
// GET query parameters in, a JSON document out, in the schema Google Public
// DNS serves at /resolve and Cloudflare serves by Accept header.  The format
// has no RFC (RFC 8427 is a different, lossless RR encoding); this service
// follows the two public resolvers' documented schema.
//
// The service owns no socket and no transport knows about it: the wiring
// builds it once and hands each HTTP-family listener (DoH, DoH3,
// HTTP-over-TLCP) one generic HTTP middleware — the ODoH service's pattern.
package jsonapi

import "net/http"

// Family configures one HTTP-family mount of the JSON API.
type Family struct {
	// Port is the family's enable switch (non-empty = the rider is mounted
	// on that family's listener) and its log identity.
	Port string
	// Path is the extra API path on the ridden listener (config.RiderMount
	// JSONPolicy.Path — "" = none; the ridden listener's DoH path always
	// serves the JSON form on Accept: application/dns-json).  On the
	// standalone site it is the API path (the listener's path, default
	// /dns-query).
	Path string
	// DOHPath is the ridden listener's RFC 8484 path: a GET there carrying
	// Accept: application/dns-json is answered in JSON (the Cloudflare
	// form); everything else passes through to the wire handler.  Empty on
	// the standalone site (no DoH handler behind it).
	DOHPath string
	// ServerName returns the SNI the client presented on the request's
	// connection — the "{name}.{domain}" client-name credential source.
	// nil reads r.TLS (crypto/tls and QUIC connections); the TLCP family
	// overrides it with its stashed-conn reader (r.TLS stays nil there).
	ServerName func(r *http.Request) string
	// CertIdentity returns the verified mTLS client certificate's SAN DNS
	// names and CN (no certificate = nil, "") — the strongest client-name
	// credential (RFC 8446 §4.4.2), armed by certificate.tls
	// client_ca_file on the hosting listener.  nil reads r.TLS; the TLCP
	// family overrides it with its stashed-conn reader.
	CertIdentity func(r *http.Request) (dnsNames []string, commonName string)
}

// FamilyStatus is the resolved listener-facing state of one family: what
// the wiring needs to log it.
type FamilyStatus struct {
	Enabled bool
	Port    string
	Path    string
}

// Config is the service configuration: one Family per HTTP transport, the
// standalone TLS site, and the credential context every site shares.
type Config struct {
	// TLS rides the DoH handler.
	TLS Family
	// QUIC rides the DoH3 handler.
	QUIC Family
	// TLCP rides the HTTP-over-TLCP handler.
	TLCP Family
	// Standalone is the dedicated TLS listener site ({ "proto": "json" }):
	// Port is its enable switch, Path the API path (default /dns-query,
	// DefaultJSONPath = DefaultQueryPath).  A
	// site of its own beside the TLS-family rider mount — the two may
	// serve together on different ports (no shared identity, unlike the
	// ODoH family's single TLS site).
	Standalone Family
	// Domain is the certificate domain the SNI client-name form is
	// relative to ("" disables that credential form).
	Domain string
}
