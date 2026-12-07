package config

import "testing"

// TestValidateODoHPaths pins the oDoH path collision rules: routeODOH
// matches the relay and configs endpoints by path before the media-type
// dispatch, so those two must differ from each other and from the target
// path always, and from a DoH endpoint whenever the ports coincide (the
// target path is the media-type-dispatched exception and may equal a DoH
// path).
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
			cfg.Server.Protocol.ODOH.RelayPath = DefaultODoHConfigsPath
		}, false},
		{"target collides with custom configs path", func(cfg *ServerConfig) {
			cfg.Server.Protocol.ODOH.TargetPath = "/keys"
			cfg.Server.Protocol.ODOH.ConfigsPath = "/keys"
		}, false},
		{"relay collides with custom configs path", func(cfg *ServerConfig) {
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
		{"http3 endpoint on the shared port", func(cfg *ServerConfig) {
			cfg.Server.Protocol.ODOH.Port = "443"
			cfg.Server.Protocol.ODOH.TargetPath = "/odoh"
			cfg.Server.Protocol.ODOH.RelayPath = "/dns-query"
			cfg.Server.Protocol.HTTP3.Port = "443"
			cfg.Server.Protocol.HTTP3.Endpoint = "/dns-query"
		}, false},
		{"http_tlcp endpoint on the shared port", func(cfg *ServerConfig) {
			cfg.Server.Protocol.ODOH.Port = "10446"
			cfg.Server.Protocol.ODOH.TargetPath = "/odoh"
			cfg.Server.Protocol.ODOH.RelayPath = "/dns-query"
			cfg.Server.Protocol.HTTPTLCP.Port = "10446"
			cfg.Server.Protocol.HTTPTLCP.Endpoint = "/dns-query"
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
