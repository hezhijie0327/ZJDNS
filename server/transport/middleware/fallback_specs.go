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
		RewriteProto: true, SetVerified: true,
		Label: "tcp fallback failed", LabelNoRoot: "tcp fallback after truncated response failed",
	},
	config.ProtoDNSCrypt: {
		To: config.ProtoDNSCryptTCP, When: FallbackWhenError,
		RewriteProto: true, KeepToOnFailure: true,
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
