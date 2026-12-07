package server

import (
	"testing"
	"time"
	"zjdns/config"
)

// TestODoHRotationPeriodWiring pins the certificate.odoh.key_rotation_period
// → tls.Config.ODoHRotatePeriod resolution: empty is the RFC 9230 §5
// RECOMMENDED daily default, the "off"/"0" sentinels disable, and validated
// durations pass through.
func TestODoHRotationPeriodWiring(t *testing.T) {
	tests := []struct {
		period string
		want   time.Duration
	}{
		{"", config.DefaultODoHKeyRotation},
		{config.ODoHRotationOff, 0},
		{"0", 0},
		{"0s", 0},
		{"30m", 30 * time.Minute},
		{"2h", 2 * time.Hour},
	}
	for _, tc := range tests {
		if got := odohRotationPeriod(tc.period); got != tc.want {
			t.Errorf("odohRotationPeriod(%q) = %s, want %s", tc.period, got, tc.want)
		}
	}
}
