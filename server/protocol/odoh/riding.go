// The Service's rider seam: the wiring's rider registry adapts the Service
// to protocol.Rider — each family mount selects the pre-built middleware
// (mode/paths live in the per-family state odoh.New constructed); the
// (the ridden listener determines the family — the single rider name
// "odoh" covers all three mounts).

package odoh

import (
	"fmt"
	"net/http"
	"zjdns/config"
	"zjdns/server/protocol"
)

// riderAdapter adapts the Service to the assembly seam.
type riderAdapter struct {
	s *Service
}

// AsRider exposes the Service through the rider assembly interface.
func (s *Service) AsRider() protocol.Rider {
	return riderAdapter{s: s}
}

// Mount returns the family's middleware; the mount settings were consumed
// by odoh.New at wiring time (the Service is built once from the whole
// listeners table).
func (a riderAdapter) Mount(family string, _ *config.RiderMount) (func(http.Handler) http.Handler, error) {
	switch family {
	case config.ProtoHTTPS:
		return a.s.DOHMiddleware(), nil
	case config.ProtoHTTP3:
		return a.s.H3Middleware(), nil
	case config.ProtoHTTPTLCP:
		return a.s.TLCPMiddleware(), nil
	default:
		return nil, fmt.Errorf("family %s cannot host oDoH", family)
	}
}
