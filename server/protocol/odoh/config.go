// Package odoh provides the Oblivious DoH (RFC 9230) server service: the
// three per-transport-family endpoints (over DoH/TLS, over DoH3/QUIC, and
// over HTTP-over-TLCP), the HPKE key identity shared by all of them, and
// the target/relay/key-config HTTP handlers.
//
// The service owns no socket and no transport knows about it: the wiring
// builds it once and hands each transport one generic HTTP middleware
// (DOHMiddleware, H3Middleware, TLCPMiddleware) plus the handler for the
// standalone TLS listener.  Everything oDoH lives here, the way everything
// DNSCrypt lives in its own package.
package odoh

import "time"

// Family configures one oDoH transport family (protocol.odoh / odoh3 /
// odoh_tlcp): serving mode, the three endpoint paths, and the relay
// forwarding policy.
type Family struct {
	// Port is the family's enable switch (non-empty = served).
	Port       string
	Mode       string // "target" (default), "relay", or "dual"
	TargetPath string // default /dns-query
	// RelayPath is the relay endpoint path (default /proxy).
	RelayPath string
	// ConfigsPath is the key-config discovery path (default
	// /.well-known/odohconfigs).
	ConfigsPath string
	// RelayAllowPrivate lets the relay forward to private, loopback,
	// link-local, and shared-address targets (relay/dual modes).
	RelayAllowPrivate bool
	// RelaySkipTLSVerify disables target certificate verification on the
	// relay-to-target hop (relay/dual modes).
	RelaySkipTLSVerify bool
	// RelayAllowPorts is the target-port allowlist of the relay
	// (relay/dual modes); empty means DefaultODoHRelayAllowPorts.
	RelayAllowPorts []int
	// ViaDOH marks the family as routed by the DoH handlers (the wiring
	// sets it from port equality).  False on the TLS family means the
	// wiring mounts StandaloneHandler on a dedicated listener instead.
	ViaDOH bool
}

// FamilyStatus is the resolved listener-facing state of one family: what
// the wiring needs to log it and mount its middleware.
type FamilyStatus struct {
	Enabled    bool
	ViaDOH     bool
	Port       string
	Mode       string
	TargetPath string
}

// Config is the service configuration: one Family per transport, plus the
// HPKE key identity shared by all of them.
type Config struct {
	// TLS rides the DoH handler when ViaDOH, else the standalone listener.
	TLS Family
	// QUIC rides the DoH3 handler (always ViaDOH).
	QUIC Family
	// TLCP rides the HTTP-over-TLCP handler (always ViaDOH).
	TLCP Family
	// KeySeed is the optional hex HPKE key seed; empty generates a random
	// key per boot.
	KeySeed string
	// RotatePeriod rotates the shared target key every period (0 = off);
	// RotateOverlap keeps each retired key decryptable that long.
	RotatePeriod  time.Duration
	RotateOverlap time.Duration
}
