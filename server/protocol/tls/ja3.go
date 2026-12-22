package tls

import (
	eTLS "gitlab.com/go-extension/tls"

	zdnsutil "zjdns/internal/dnsutil"
)

// clientHelloJA3 renders a received ClientHello in JA3 string form
// (zdnsutil.JA3) for the handshake log.  The version is the greatest the
// client offered — 772 for a TLS 1.3 hello — the convention tlsfinger
// records its presets with, so a logged line compares against a preset
// directly.
func clientHelloJA3(info *eTLS.ClientHelloInfo) string {
	groups := make([]uint16, len(info.SupportedCurves))
	for i, c := range info.SupportedCurves {
		groups[i] = uint16(c)
	}
	return zdnsutil.JA3(zdnsutil.MaxUint16(info.SupportedVersions), info.CipherSuites, info.Extensions, groups, info.SupportedPoints)
}
