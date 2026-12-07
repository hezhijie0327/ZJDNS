package config

import "testing"

// TestValidateODoHPaths pins the oDoH path collision rules: routeODOH
// matches the relay and configs endpoints by path before the media-type
// dispatch, so those two must differ from each other and from the target
// path always, and from the family's DoH endpoint whenever the family rides
// that listener (the target path is the media-type-dispatched exception and
// may equal a DoH path).  Families live on separate HTTP stacks, so there
// are no cross-family path rules.
func TestValidateODoHPaths(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(cfg *ServerConfig)
		wantOK bool
	}{
		{"defaults", func(*ServerConfig) {}, true},
		{"routedns-style relay path", func(cfg *ServerConfig) { cfg.Server.Protocol.ODOH.RelayPath = "/proxy" }, true},
		{"public relay path", func(cfg *ServerConfig) { cfg.Server.Protocol.ODOH.RelayPath = "/relay" }, true},
		{"relay collides with target path", func(cfg *ServerConfig) {
			cfg.Server.Protocol.ODOH.RelayPath = "/dns-query"
			cfg.Server.Protocol.ODOH.Port = "8443"
		}, false},
		{"relay collides with default configs path", func(cfg *ServerConfig) {
			cfg.Server.Protocol.ODOH.Port = "443"
			cfg.Server.Protocol.ODOH.RelayPath = DefaultODoHConfigsPath
		}, false},
		{"target collides with custom configs path", func(cfg *ServerConfig) {
			cfg.Server.Protocol.ODOH.Port = "443"
			cfg.Server.Protocol.ODOH.TargetPath = "/keys"
			cfg.Server.Protocol.ODOH.ConfigsPath = "/keys"
		}, false},
		{"relay collides with custom configs path", func(cfg *ServerConfig) {
			cfg.Server.Protocol.ODOH.Port = "443"
			cfg.Server.Protocol.ODOH.RelayPath = "/meta"
			cfg.Server.Protocol.ODOH.ConfigsPath = "/meta"
		}, false},
		{"doh endpoint on another port", func(cfg *ServerConfig) {
			cfg.Server.Protocol.ODOH.Port = "8443"
			cfg.Server.Protocol.ODOH.TargetPath = "/odoh"
			cfg.Server.Protocol.ODOH.RelayPath = "/dns-query"
			cfg.Server.Protocol.HTTPS.Port = "443"
			cfg.Server.Protocol.HTTPS.Endpoint = "/dns-query"
		}, true},
		{"target path equals shared doh endpoint", func(cfg *ServerConfig) {
			cfg.Server.Protocol.ODOH.Port = "443"
			cfg.Server.Protocol.ODOH.TargetPath = "/dns-query"
			cfg.Server.Protocol.ODOH.RelayPath = "/proxy"
			cfg.Server.Protocol.HTTPS.Port = "443"
			cfg.Server.Protocol.HTTPS.Endpoint = "/dns-query"
		}, true},
		{"relay on shared doh endpoint", func(cfg *ServerConfig) {
			cfg.Server.Protocol.ODOH.Port = "443"
			cfg.Server.Protocol.ODOH.TargetPath = "/odoh"
			cfg.Server.Protocol.ODOH.RelayPath = "/dns-query"
			cfg.Server.Protocol.HTTPS.Port = "443"
			cfg.Server.Protocol.HTTPS.Endpoint = "/dns-query"
		}, false},
		{"configs on shared doh endpoint", func(cfg *ServerConfig) {
			cfg.Server.Protocol.ODOH.Port = "443"
			cfg.Server.Protocol.ODOH.TargetPath = "/odoh"
			cfg.Server.Protocol.ODOH.ConfigsPath = "/dns-query"
			cfg.Server.Protocol.HTTPS.Port = "443"
			cfg.Server.Protocol.HTTPS.Endpoint = "/dns-query"
		}, false},
		// The odoh (TLS) family no longer rides http3/http_tlcp: their
		// endpoints live on separate HTTP stacks, so a coincidental port
		// match with a colliding path is fine.
		{"http3 endpoint on a coincidental port", func(cfg *ServerConfig) {
			cfg.Server.Protocol.ODOH.Port = "443"
			cfg.Server.Protocol.ODOH.TargetPath = "/odoh"
			cfg.Server.Protocol.ODOH.RelayPath = "/dns-query"
			cfg.Server.Protocol.HTTP3.Port = "443"
			cfg.Server.Protocol.HTTP3.Endpoint = "/dns-query"
		}, true},
		{"http_tlcp endpoint on a coincidental port", func(cfg *ServerConfig) {
			cfg.Server.Protocol.ODOH.Port = "10446"
			cfg.Server.Protocol.ODOH.TargetPath = "/odoh"
			cfg.Server.Protocol.ODOH.RelayPath = "/dns-query"
			cfg.Server.Protocol.HTTPTLCP.Port = "10446"
			cfg.Server.Protocol.HTTPTLCP.Endpoint = "/dns-query"
		}, true},
		// odoh3 rides the DoH3 listener: its port is pinned to http3.port
		// and its relay/configs paths must differ from the DoH3 endpoint.
		{"odoh3 port pinned to http3", func(cfg *ServerConfig) {
			cfg.Server.Protocol.HTTP3.Port = "443"
			cfg.Server.Protocol.ODOH3.Port = "8443"
		}, false},
		{"odoh3 without http3", func(cfg *ServerConfig) {
			cfg.Server.Protocol.ODOH3.Port = "443"
		}, false},
		{"odoh3 relay on shared doh3 endpoint", func(cfg *ServerConfig) {
			cfg.Server.Protocol.HTTP3.Port = "443"
			cfg.Server.Protocol.HTTP3.Endpoint = "/dns-query"
			cfg.Server.Protocol.ODOH3.Port = "443"
			cfg.Server.Protocol.ODOH3.TargetPath = "/odoh"
			cfg.Server.Protocol.ODOH3.RelayPath = "/dns-query"
		}, false},
		{"odoh3 target may share doh3 endpoint", func(cfg *ServerConfig) {
			cfg.Server.Protocol.HTTP3.Port = "443"
			cfg.Server.Protocol.HTTP3.Endpoint = "/dns-query"
			cfg.Server.Protocol.ODOH3.Port = "443"
			cfg.Server.Protocol.ODOH3.TargetPath = "/dns-query"
			cfg.Server.Protocol.ODOH3.RelayPath = "/proxy"
		}, true},
		// odoh_tlcp rides the HTTP-over-TLCP listener the same way.
		{"odoh_tlcp port pinned to http_tlcp", func(cfg *ServerConfig) {
			cfg.Server.Protocol.HTTPTLCP.Port = "443"
			cfg.Server.Protocol.ODOHTLCP.Port = "8443"
		}, false},
		{"odoh_tlcp without http_tlcp", func(cfg *ServerConfig) {
			cfg.Server.Protocol.ODOHTLCP.Port = "443"
		}, false},
		{"odoh_tlcp relay on shared doh-tlcp endpoint", func(cfg *ServerConfig) {
			cfg.Server.Protocol.HTTPTLCP.Port = "10446"
			cfg.Server.Protocol.HTTPTLCP.Endpoint = "/dns-query"
			cfg.Server.Protocol.ODOHTLCP.Port = "10446"
			cfg.Server.Protocol.ODOHTLCP.TargetPath = "/odoh"
			cfg.Server.Protocol.ODOHTLCP.RelayPath = "/dns-query"
		}, false},
	}
	for _, tc := range tests {
		cfg := NewDefaultServerConfig()
		tc.mutate(cfg)
		err := validateODoHSettings(cfg)
		if tc.wantOK != (err == nil) {
			t.Errorf("%s: validateODoHSettings = %v, want valid=%t", tc.name, err, tc.wantOK)
		}
	}
}
