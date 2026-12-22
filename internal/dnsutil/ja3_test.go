package dnsutil

import "testing"

// TestJA3 pins the string form and the two rules an operator relies on:
// GREASE values are left out (they change per hello), and every other value
// keeps its wire order.
func TestJA3(t *testing.T) {
	tests := []struct {
		name                  string
		version               uint16
		ciphers, exts, groups []uint16
		points                []uint8
		want                  string
	}{
		{
			name:    "firefox-shaped",
			version: 772,
			ciphers: []uint16{4865, 4867, 4866, 49195, 49199},
			exts:    []uint16{23, 65281, 10, 11, 35, 16},
			groups:  []uint16{4588, 29, 23, 24, 25},
			points:  []uint8{0},
			want:    "772,4865-4867-4866-49195-49199,23-65281-10-11-35-16,4588-29-23-24-25,0",
		},
		{
			name:    "grease dropped where it stands",
			version: 771,
			ciphers: []uint16{0x0a0a, 4865, 0xfafa, 4866},
			exts:    []uint16{0x1a1a, 0, 23, 0x2a2a},
			groups:  []uint16{0x3a3a, 29, 23},
			points:  []uint8{0},
			want:    "771,4865-4866,0-23,29-23,0",
		},
		{
			name: "lists absent, as a TLS 1.3 hello has no point formats",
			want: "0,,,,",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := JA3(tt.version, tt.ciphers, tt.exts, tt.groups, tt.points); got != tt.want {
				t.Errorf("JA3 = %q, want %q", got, tt.want)
			}
		})
	}
}

// TestMaxUint16 covers the empty case the handshake path can see when a
// client omits supported_versions, and the GREASE a client may salt it with.
func TestMaxUint16(t *testing.T) {
	if got := MaxUint16(nil); got != 0 {
		t.Errorf("MaxUint16(nil) = %d, want 0", got)
	}
	if got := MaxUint16([]uint16{771, 0x1a1a, 772, 0xfafa}); got != 772 {
		t.Errorf("MaxUint16 with GREASE = %d, want 772", got)
	}
	if got := MaxUint16([]uint16{0x0a0a, 0x1a1a}); got != 0 {
		t.Errorf("MaxUint16 of GREASE only = %d, want 0", got)
	}
}
