// The cross-line fallback policies: sibling line, trigger, budget and
// labelling per primary line — the exact semantics of the legacy
// dispatcher branches, composed instead of hardcoded.

package middleware

import (
	"zjdns/config"
)

// fallbackSpecs pins the four cross-line policies.  The Timeout field is
// filled from the Stack's per-exchange budget at composition time.
var fallbackSpecs = map[string]*FallbackSpec{
	config.ProtoUDP: {
		To: config.ProtoTCP, When: FallbackWhenErrorOrTruncated,
		// FreshCtx: the pooled UDP attempt may consume the whole budget by
		// design — a blackhole upstream waits out the caller's deadline for
		// a late response (pool/udp_conn retransmit discipline), and a
		// WithTimeout over the already-expired parent would fail the TCP
		// rescue on its first select (the DNSCrypt spec carries FreshCtx
		// for the identical primary behavior).
		FreshCtx:     true,
		RewriteProto: true,
		Label:        "tcp fallback failed", LabelNoRoot: "tcp fallback after truncated response failed",
	},
	config.ProtoDNSCrypt: {
		To: config.ProtoDNSCryptTCP, When: FallbackWhenError,
		RewriteProto: true, KeepsToOnFailure: true,
		// FreshCtx: the UDP attempt may exhaust the caller deadline on a
		// silent port (no dnscrypt UDP bound on a shared-TCP deployment) —
		// the legacy branch COMMENT stated fresh-context intent even though
		// its code inherited the parent; the middleware implements the
		// intent.
		FreshCtx: true,
	},
	config.ProtoDTLS: {
		To: config.ProtoTLS, When: FallbackWhenError,
		FreshCtx: true, Label: "tls fallback failed",
	},
	config.ProtoDTLCP: {
		To: config.ProtoTLCP, When: FallbackWhenError,
		FreshCtx: true, Label: "tlcp fallback failed",
	},
}
