package config

import "testing"

// TestValidateODoHKeyRotation pins the certificate.odoh.key_rotation_period
// semantics: empty is the RFC 9230 §5 RECOMMENDED daily default, the
// "off"/zero sentinels disable rotation, and anything else is a duration
// above the 1m floor.
func TestValidateODoHKeyRotation(t *testing.T) {
	tests := []struct {
		period string
		wantOK bool
	}{
		{"", true},              // default: RFC 9230 §5 daily rotation
		{ODoHRotationOff, true}, // explicit disable
		{"0", true},             // explicit disable
		{"0s", true},            // explicit disable
		{"24h", true},           // explicit period
		{"1m", true},            // floor boundary
		{"59s", false},          // below the floor
		{"garbage", false},      // not a duration
	}
	for _, tc := range tests {
		cfg := NewDefaultServerConfig()
		cfg.Server.Protocol.ODOH.Port = "443"
		cfg.Server.Certificate.ODOH.KeyRotationPeriod = tc.period
		err := validateODoHSettings(cfg)
		if tc.wantOK != (err == nil) {
			t.Errorf("key_rotation_period %q: validateODoHSettings = %v, want valid=%t", tc.period, err, tc.wantOK)
		}
	}

	// The overlap floor is unchanged: below 1m is still rejected.
	cfg := NewDefaultServerConfig()
	cfg.Server.Protocol.ODOH.Port = "443"
	cfg.Server.Certificate.ODOH.KeyRotationOverlap = "30s"
	if err := validateODoHSettings(cfg); err == nil {
		t.Error("key_rotation_overlap 30s must stay below the 1m floor rejection")
	}
}
