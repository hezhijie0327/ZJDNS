package config

import "testing"

// TestValidateODoHSites pins the oDoH serving-site rules: routeODOH matches
// the relay and configs endpoints by path before the media-type dispatch,
// so those two must differ from each other and from the target path always,
// and — for rider mounts sharing the ridden listener's path space — from
// the ridden path (the target path is the media-type-dispatched exception
// and may equal it).  Riding is explicit in the listeners table: a rider on
// a configured listener inherits that listener's port; a standalone odoh
// entry owns its port and its own path space, and conflicts with any other
// listener on the same port.
func TestValidateODoHSites(t *testing.T) {
	base := func() *ServerConfig {
		cfg := NewDefaultServerConfig()
		cfg.Server.Certificate.Domain = "test.example.com"
		cfg.Server.Certificate.TLS = TLSCertificate{SelfSigned: true}
		cfg.Server.Listeners = append(cfg.Server.Listeners,
			ListenerConfig{Proto: ProtoHTTPS, Port: "443", Path: DefaultQueryPath})
		return cfg
	}
	tests := []struct {
		name   string
		mutate func(cfg *ServerConfig)
		wantOK bool
	}{
		{"standalone defaults", func(cfg *ServerConfig) {
			cfg.Server.Listeners = append(cfg.Server.Listeners, ListenerConfig{Proto: ProtoODOH, Port: "8443"})
		}, true},
		{"standalone relay collides with target", func(cfg *ServerConfig) {
			cfg.Server.Listeners = append(cfg.Server.Listeners,
				ListenerConfig{Proto: ProtoODOH, Port: "8443", Paths: &ODoHPaths{RelayPath: "/dns-query"}})
		}, false},
		{"standalone relay collides with configs", func(cfg *ServerConfig) {
			cfg.Server.Listeners = append(cfg.Server.Listeners,
				ListenerConfig{Proto: ProtoODOH, Port: "8443", Paths: &ODoHPaths{RelayPath: DefaultODoHConfigsPath}})
		}, false},
		{"standalone target collides with configs", func(cfg *ServerConfig) {
			cfg.Server.Listeners = append(cfg.Server.Listeners,
				ListenerConfig{Proto: ProtoODOH, Port: "8443", Paths: &ODoHPaths{TargetPath: "/keys", ConfigsPath: "/keys"}})
		}, false},
		{"standalone on the doh port conflicts", func(cfg *ServerConfig) {
			cfg.Server.Listeners = append(cfg.Server.Listeners, ListenerConfig{Proto: ProtoODOH, Port: "443"})
		}, false},
		{"rider defaults", func(cfg *ServerConfig) {
			l := cfg.Listener(ProtoHTTPS)
			l.Riders = []RiderMount{{Name: "odoh"}}
		}, true},
		{"rider target may equal ridden path", func(cfg *ServerConfig) {
			l := cfg.Listener(ProtoHTTPS)
			l.Riders = []RiderMount{{Name: "odoh", Paths: &ODoHPaths{TargetPath: DefaultQueryPath, RelayPath: DefaultODoHRelayPath}}}
		}, true},
		{"rider relay shadows ridden path", func(cfg *ServerConfig) {
			l := cfg.Listener(ProtoHTTPS)
			l.Riders = []RiderMount{{Name: "odoh", Paths: &ODoHPaths{TargetPath: "/odoh", RelayPath: DefaultQueryPath}}}
		}, false},
		{"rider configs shadow ridden path", func(cfg *ServerConfig) {
			l := cfg.Listener(ProtoHTTPS)
			l.Riders = []RiderMount{{Name: "odoh", Paths: &ODoHPaths{TargetPath: "/odoh", ConfigsPath: DefaultQueryPath}}}
		}, false},
		{"rider on a non-HTTP listener", func(cfg *ServerConfig) {
			l := cfg.Listener(ProtoUDP)
			l.Riders = []RiderMount{{Name: "odoh"}}
		}, false},
		{"rider with unknown name", func(cfg *ServerConfig) {
			l := cfg.Listener(ProtoHTTPS)
			l.Riders = []RiderMount{{Name: "bogus"}}
		}, false},
		{"rider with bad mode", func(cfg *ServerConfig) {
			l := cfg.Listener(ProtoHTTPS)
			l.Riders = []RiderMount{{Name: "odoh", Mode: "sideways"}}
		}, false},
		{"standalone bad mode", func(cfg *ServerConfig) {
			cfg.Server.Listeners = append(cfg.Server.Listeners,
				ListenerConfig{Proto: ProtoODOH, Port: "8443", Mode: "sideways"})
		}, false},
	}
	for _, tc := range tests {
		cfg := base()
		tc.mutate(cfg)
		err := validatePorts(cfg)
		if err == nil {
			err = validateListeners(cfg)
		}
		if tc.wantOK != (err == nil) {
			t.Errorf("%s: validate = %v, want valid=%t", tc.name, err, tc.wantOK)
		}
	}
}
