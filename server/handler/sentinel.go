// RFC 8509 root-key sentinels: the two special leftmost labels
// `root-key-sentinel-is-ta-<key-tag>` / `root-key-sentinel-not-ta-<key-tag>`
// let anyone probe which root KSKs a validating resolver currently trusts —
// the detection mechanism for the root key rollover (KSK-2017 tag 20326 →
// KSK-2024 tag 38696, October 2026).
//
// Draft semantics (RFC 8509 §2): the special processing triggers only after
// the response validated Secure (and CD unset, QTYPE A/AAAA, OPCODE QUERY),
// and the key tag in the label is exactly five digits, zero-padded — any
// other label is an ordinary name.  Trusted tag: answer unchanged
// (is-ta) / SERVFAIL (not-ta); untrusted tag: SERVFAIL (is-ta) / unchanged
// (not-ta).  SERVFAIL carries an empty answer section.

package handler

import (
	"strconv"
	"strings"
	"zjdns/internal/pool"

	"codeberg.org/miekg/dns"
)

const (
	sentinelIsTAPrefix  = "root-key-sentinel-is-ta-"
	sentinelNotTAPrefix = "root-key-sentinel-not-ta-"
)

// RootKeySentinelLabel parses the leftmost label of qname as an RFC 8509
// sentinel: mode true = is-ta, false = not-ta; the key tag must be exactly
// five decimal digits, zero-padded (RFC 8509 §2.1 — any other label is an
// ordinary name and must not trigger the mechanism).
func RootKeySentinelLabel(qname string) (isTA bool, tag uint16, ok bool) {
	if qname == "" {
		return false, 0, false
	}
	leftmost := qname
	if i := strings.IndexByte(qname, '.'); i >= 0 {
		leftmost = qname[:i]
		if i == len(qname)-1 {
			return false, 0, false // nothing below the sentinel label
		}
	}
	prefix, isTA := sentinelIsTAPrefix, true
	if strings.HasPrefix(leftmost, sentinelNotTAPrefix) {
		prefix, isTA = sentinelNotTAPrefix, false
	} else if !strings.HasPrefix(leftmost, sentinelIsTAPrefix) {
		return false, 0, false
	}
	tagStr := leftmost[len(prefix):]
	if len(tagStr) != 5 {
		return false, 0, false
	}
	v, err := strconv.ParseUint(tagStr, 10, 16)
	if err != nil {
		return false, 0, false
	}
	return isTA, uint16(v), true //nolint:gosec // G115: bounded by ParseUint 16-bit
}

// ApplyRootKeySentinel implements RFC 8509 §2.2 on a validated response:
// it returns resp unchanged when the sentinel does not apply (not validated,
// CD set, non-A/AAAA, or the label is not a sentinel), and otherwise either
// resp or a SERVFAIL response with an empty answer per the tag check.
// trusted reports whether the key tag belongs to an active root KSK the
// resolver currently trusts (its trust-anchor store).
func ApplyRootKeySentinel(resp, req *dns.Msg, qname string, qtype uint16, cd, validated bool, trusted func(uint16) bool) *dns.Msg {
	if resp == nil || !validated || cd {
		return resp
	}
	if qtype != dns.TypeA && qtype != dns.TypeAAAA {
		return resp
	}
	isTA, tag, ok := RootKeySentinelLabel(qname)
	if !ok || trusted == nil {
		return resp
	}
	trustedKey := trusted(tag)
	if isTA == trustedKey {
		return resp // original answer: the sentinel condition matches
	}
	// SERVFAIL with an empty answer (RFC 8509 §2.2): drop the pooled wire of
	// the discarded response before replacing it.
	if resp.Data != nil {
		pool.ReleaseWire(resp.Data)
	}
	msg := BuildResponseMsg(req)
	msg.Rcode = dns.RcodeServerFailure
	return msg
}
