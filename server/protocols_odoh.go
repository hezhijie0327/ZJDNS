package server

import (
	"time"
	"zjdns/config"
	"zjdns/server/protocol/odoh"
)

// parseODoHDuration converts a validated key_rotation_* config value to a
// duration; "" parses to 0 (overlap default).  The value passed LoadConfig's
// validation already.
func parseODoHDuration(v string) time.Duration {
	d, _ := time.ParseDuration(v)
	return d
}

// odohRotationPeriod resolves certificate.odoh.key_rotation_period to the
// rotation period: "" is the RFC 9230 §5 RECOMMENDED daily default, the
// ODoHRotationOff ("off"/"0") sentinel disables rotation, and any other
// validated duration passes through (floor 1m).
func odohRotationPeriod(v string) time.Duration {
	switch v {
	case "":
		return config.DefaultODoHKeyRotation
	case config.ODoHRotationOff, "0":
		return 0
	}
	d, _ := time.ParseDuration(v)
	return d
}

// odohTLSFamily resolves the ODoH TLS family: the standalone entry's own
// site, or the odoh rider on the DoH listener (ViaDOH).  Validation makes
// the two mutually exclusive — one TLS-family serving site.
func odohTLSFamily(cfg *config.ServerConfig) odoh.Family {
	if l := cfg.Listener(config.ProtoODoH); l != nil {
		return odohFamilyConfig(cfg.ListenerPort(config.ProtoODoH), &l.ODoHPolicy, l.Relay, false)
	}
	if l := cfg.Listener(config.ProtoHTTPS); l != nil {
		if m := l.Rider(config.RiderODoH); m != nil {
			return odohFamilyConfig(cfg.ListenerPort(config.ProtoHTTPS), &m.ODoHPolicy, m.Relay, true)
		}
	}
	return odoh.Family{}
}

// odohRiderFamily resolves a rider-only family (QUIC / TLCP): the odoh
// rider mount on the family's listener.
func odohRiderFamily(cfg *config.ServerConfig, l *config.ListenerConfig) odoh.Family {
	if l == nil {
		return odoh.Family{}
	}
	m := l.Rider(config.RiderODoH)
	if m == nil {
		return odoh.Family{}
	}
	return odohFamilyConfig(cfg.ListenerPort(l.Proto), &m.ODoHPolicy, m.Relay, true)
}

// odohFamilyConfig converts one ODoH transport family's listener block to
// the odoh service's family config; viaDOH records whether the family's
// HTTP handlers route it (inherent for riders).  relay is the mount's (or
// the standalone entry's) shared relay policy; nil = relay defaults.
func odohFamilyConfig(port string, pol *config.ODoHPolicy, relay *config.RelayPolicy, viaDOH bool) odoh.Family {
	f := odoh.Family{
		Port:   port,
		Mode:   pol.Mode,
		Relay:  relay,
		ViaDOH: viaDOH,
	}
	if pol.Paths != nil {
		f.Paths = pol.Paths
	}
	return f
}
