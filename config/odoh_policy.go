package config

// ODoHPolicy holds one ODoH serving site's settings — a standalone listener
// entry or a rider mount; the HPKE key identity is shared by all sites and
// lives in certificate.odoh.  Flattened into its parent JSON.
type ODoHPolicy struct {
	// Paths groups the family's three endpoint paths — one vocabulary,
	// the shape mirroring the relay{} policy block beside it.  (Plural:
	// the listener's own "path" key is the HTTP query path.)
	Paths *ODoHPaths `json:"paths,omitzero"`
	// Mode is one of "target" (default), "relay", or "dual".  A relay
	// forwards oblivious queries to targethost/targetpath without reading
	// them; dual serves both roles plus the key-config endpoint.
	Mode string `json:"mode,omitzero"`
	// Relay is the relay role's forwarding policy (relay/dual modes;
	// pointer = relay serving enabled, project pattern).  Shared with the
	// anonymized DNSCrypt rider — one RelayPolicy vocabulary.
	Relay *RelayPolicy `json:"relay,omitzero"`
}

// ODoHPaths are the ODoH family's three endpoint paths.  Defaults: target
// /dns-query, relay /proxy (the folbricht/routedns reference — relay
// stamps advertise the operator's path, so override to match), configs
// /.well-known/odohconfigs (RFC 9230 §5 leaves discovery out of scope;
// the default is the de-facto odoh-go/routedns convention).
type ODoHPaths struct {
	// TargetPath is the ODoH target query path — the "targetpath" the
	// relay template carries (RFC 9230 §4.1).  It is matched by media
	// type and may equal a shared-port DoH path.
	TargetPath string `json:"target,omitzero"`
	// RelayPath is the relay endpoint path.  It must not shadow the
	// target, configs, or the ridden listener's DoH path — the relay is
	// matched by path before the media-type dispatch.
	RelayPath string `json:"relay,omitzero"`
	// ConfigsPath is the key-config discovery path.  Like paths.relay, it
	// must not shadow the family's shared-port DoH path.
	ConfigsPath string `json:"configs,omitzero"`
}

// ODoHIdentity holds the HPKE key material shared by every ODoH transport
// family (the same pattern as certificate.dnscrypt holding the DNSCrypt
// identity keys).
type ODoHIdentity struct {
	// KeySeed is the optional hex HPKE key seed.  Fixed seed = stable
	// ObliviousDoHConfigs across restarts; empty generates a fresh key at
	// boot (clients re-fetch configs automatically).
	KeySeed string `json:"key_seed,omitzero"`
	// KeyRotationPeriod rotates the target key: a fresh random keypair
	// every period, published immediately at /.well-known/odohconfigs
	// (clients adopt it on their next fetch).  Default 24h — RFC 9230 §5
	// RECOMMENDS rotating keys every day; the explicit "off" (or "0")
	// sentinel keeps one key per process.  Go duration string, minimum 1m.
	KeyRotationPeriod string `json:"key_rotation_period,omitzero"`
	// KeyRotationOverlap keeps each retired key DECRYPTABLE for this long
	// after rotation: clients may cache configs for up to the configs
	// Cache-Control lifetime and still seal queries to the old key, which
	// then answers 401 and refetches.  Default 24h when rotation is on;
	// Go duration string, minimum 1m.
	KeyRotationOverlap string `json:"key_rotation_overlap,omitzero"`
}

// targetPath returns the target endpoint path (the default applied).
func (p *ODoHPolicy) targetPath() string {
	if p.Paths == nil || p.Paths.TargetPath == "" {
		return DefaultODoHTargetPath
	}
	return p.Paths.TargetPath
}

// relayPath returns the relay endpoint path (the default applied).
func (p *ODoHPolicy) relayPath() string {
	if p.Paths == nil || p.Paths.RelayPath == "" {
		return DefaultODoHRelayPath
	}
	return p.Paths.RelayPath
}

// configsPath returns the key-config discovery path (the default applied).
func (p *ODoHPolicy) configsPath() string {
	if p.Paths == nil || p.Paths.ConfigsPath == "" {
		return DefaultODoHConfigsPath
	}
	return p.Paths.ConfigsPath
}
