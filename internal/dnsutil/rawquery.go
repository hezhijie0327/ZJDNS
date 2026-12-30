// Raw query-string scanning: the DoH GET and JSON API request paths need
// one or a few parameters, not the full url.Values map — a single pass over
// the raw query costs a fraction of url.ParseQuery's per-segment splitting
// and map build.  The semantics mirror ParseQuery: '&' separates segments,
// the first '=' splits key from value (a key without one carries the empty
// value), both sides are QueryUnescaped ('+' becomes a space), the first
// occurrence of a key wins, and a segment whose escape decoding fails is
// skipped the way Query()'s discarded error keeps the parsed remainder.
package dnsutil

import (
	"net/url"
	"strings"
)

// RawQueryParam returns the first NON-EMPTY value of key in the raw query
// string — the url.Values.Get("k") != "" shape the DoH wire-GET routing
// checks, where a present-but-empty parameter is not a signal.
func RawQueryParam(rawQuery, key string) (string, bool) {
	var found string
	foundOK := false
	RawQueryForEach(rawQuery, func(k, v string) {
		if !foundOK && k == key && v != "" {
			found, foundOK = v, true
		}
	})
	return found, foundOK
}

// RawQueryForEach walks every decoded key/value pair of the raw query
// string, calling fn per pair in order.  fn must not retain k or v beyond
// the call.
func RawQueryForEach(rawQuery string, fn func(key, value string)) {
	for rawQuery != "" {
		var seg string
		if i := strings.IndexByte(rawQuery, '&'); i >= 0 {
			seg, rawQuery = rawQuery[:i], rawQuery[i+1:]
		} else {
			seg, rawQuery = rawQuery, ""
		}
		if seg == "" {
			continue
		}
		// ParseQuery rejects any semicolon-carrying segment outright and
		// Query() discards the error — the whole segment must go, not just
		// its key side (ParseQuery checks before the '=' split).
		if strings.Contains(seg, ";") {
			continue
		}
		k, v := seg, ""
		if i := strings.IndexByte(seg, '='); i >= 0 {
			k, v = seg[:i], seg[i+1:]
		}
		dk, err := url.QueryUnescape(k)
		if err != nil {
			continue // the segment's key does not decode — Query() would have errored past it
		}
		dv, err := url.QueryUnescape(v)
		if err != nil {
			continue
		}
		fn(dk, dv)
	}
}
