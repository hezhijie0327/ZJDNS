// RFC 5001 DNS NSID: server identifier resolution and request detection.
package edns

import (
	"os"
	"sync"
	"zjdns/config"

	"codeberg.org/miekg/dns"
)

// maxNSIDPayload caps the NSID payload length — a sanity bound, not a
// protocol limit (RFC 5001 §2.3 leaves the payload opaque and unbounded).
const maxNSIDPayload = 128

var (
	nsidOnce    sync.Once
	nsidPayload string
)

// ServerNSID returns this server's NSID identifier (the RFC 5001 §2.3
// payload): the OS hostname, resolved once at handler init, falling back to
// config.DefaultProjectName when the hostname is unavailable (mirroring the
// id.server/hostname.bind CHAOS fallback), truncated to the 128-byte sanity
// cap.
func ServerNSID() string {
	nsidOnce.Do(func() {
		host, err := os.Hostname()
		if err != nil || host == "" {
			host = config.DefaultProjectName
		}
		if len(host) > maxNSIDPayload {
			host = host[:maxNSIDPayload]
		}
		nsidPayload = host
	})
	return nsidPayload
}

// QueryNSID reports whether the request carries an NSID option (RFC 5001
// §2.1: an empty NSID option signals the desire for identification).
// §2.2: any NSID payload data in the query MUST be ignored — only the
// option's presence gates the response, mirroring the §6.1.3 option-in →
// option-out pattern: no NSID in the request, no NSID in the response.
func QueryNSID(req *dns.Msg) bool {
	if req == nil {
		return false
	}
	for _, o := range req.Pseudo {
		if _, ok := o.(*dns.NSID); ok {
			return true
		}
	}
	return false
}
