// The Service's rider seam: the wiring's rider registry adapts the Service
// to protocol.Rider — one rider name "json" covers all three family mounts
// (the ridden listener determines the family).

package jsonapi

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
// by New at wiring time (the Service is built once from the whole listeners
// table).
func (a riderAdapter) Mount(family string, _ *config.RiderMount) (func(http.Handler) http.Handler, error) {
	f := a.s.families[family]
	if f == nil {
		return nil, fmt.Errorf("family %s has no json rider mounted", family)
	}
	return a.s.middleware(f), nil
}
