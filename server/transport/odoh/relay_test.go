package odoh

import (
	"math"
	"strconv"
	"testing"
	"time"
)

// TestParseMaxAge covers the Cache-Control max-age directive and the
// multiply bound: a value whose nanoseconds do not fit a Duration reads as
// malformed (0), never as whatever the product wraps to.
func TestParseMaxAge(t *testing.T) {
	tests := []struct {
		in   string
		want time.Duration
	}{
		{"", 0},
		{"max-age=0", 0},
		{"max-age=86400", 86400 * time.Second},
		{"public, max-age=3600, immutable", 3600 * time.Second},
		{"max-age=-1", 0},
		{"max-age=abc", 0},
		{"max-age=", 0},
		{"s-maxage=60", 0},
		// math.MaxInt64 nanoseconds is ~292 years; one second past that
		// overflows the multiply.
		{"max-age=" + strconv.Itoa(math.MaxInt64/int(time.Second)), time.Duration(math.MaxInt64/int(time.Second)) * time.Second},
		{"max-age=" + strconv.Itoa(math.MaxInt64/int(time.Second)+1), 0},
		{"max-age=99999999999", 0},
		{"max-age=99999999999999999999", 0}, // past int itself: Atoi fails
	}
	for _, tt := range tests {
		if got := parseMaxAge(tt.in); got != tt.want {
			t.Errorf("parseMaxAge(%q) = %v, want %v", tt.in, got, tt.want)
		}
	}
}
