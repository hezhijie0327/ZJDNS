// Upstream ClientHello profiles (UpstreamServer.TLSFingerprint).  The
// profile decides what an upstream — and whatever sits between — can read
// off the wire before a single DNS byte flows; identity, pins and session
// state are stamped on top by eTLSClientConfig.

package tls

import (
	"zjdns/config"

	eTLS "gitlab.com/go-extension/tls"
	"gitlab.com/go-extension/tlsfinger"
)

// browserFingerprints are the browser ClientHellos tlsfinger records, by
// profile name.  Each is the browser's current shape — a fixed cipher list
// and extension order, GREASE, and the Behaviour behind them (alert and
// ChangeCipherSpec handling, the TCP keepalive cadence).  The RFC 8998 SM
// suites and AEGIS stay off in every one of them: no browser offers them,
// and a ClientHello that did would be its own profile.  Certificate
// compression is kept.  Chrome and Edge resolve their AES or ChaCha20
// variant by the CPU's AES support, as the browsers do.
var browserFingerprints = map[string]tlsfinger.Finger{
	config.TLSFingerprintFirefox: tlsfinger.Finger_Firefox,
	config.TLSFingerprintChrome:  tlsfinger.Finger_Chrome,
	config.TLSFingerprintEdge:    tlsfinger.Finger_Edge,
	config.TLSFingerprintSafari:  tlsfinger.Finger_Safari,
}

// fingerprintConfig returns the eTLS Config an upstream client sends its
// ClientHello from.
//
//	firefox | chrome | edge | safari: the browser's ClientHello.
//	go:      eTLS's default, the standard library's ClientHello.
//	all:     the default — every secure suite, curve and extension eTLS
//	         implements, so whatever the upstream speaks the handshake can
//	         reach it.  The breadth is itself a fingerprint.
func fingerprintConfig(policy string) *eTLS.Config {
	if finger, ok := browserFingerprints[policy]; ok {
		// The presets are package-level values every goroutine shares —
		// clone before the caller's first write.
		return finger.Clone()
	}
	switch policy {
	case config.TLSFingerprintGo:
		return &eTLS.Config{}
	default:
		return &eTLS.Config{
			// RFC 8998: offer SM cipher suites (TLS_SM4_GCM_SM3/CCM_SM3) and
			// CurveSM2 — eTLS keeps them off unless asked. Non-SM upstreams
			// are unaffected (SM ranks last in eTLS preference order).
			// AllSupportedExtensions puts every extended TLS extension on the
			// wire: ECH/ALPS/delegated credentials stay dormant until their
			// feature config is set, while compress_certificate is default-on
			// — the ClientHello advertises zlib/brotli/zstd (RFC 8879), letting
			// capable upstreams shrink their certificate flights
			// (TestUpstreamClientOffersCertCompression).
			Defaults:         eTLS.Defaults{AllSecureCipherSuites: true, AllSecureCurves: true, AllSupportedExtensions: true},
			CurvePreferences: []eTLS.CurveID{},
		}
	}
}
