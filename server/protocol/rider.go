// The rider assembly seam: a rider is a service mounted onto HTTP-family
// listener stacks (ODoH and the JSON API today).  The wiring keeps a local name→Rider
// registry, and every listener entry's riders[] mounts resolve through it —
// the listener entries and the descriptor AcceptsRiders lists are the
// config-side contract; this interface is the code-side one.

package protocol

import (
	"fmt"
	"net/http"
	"zjdns/config"
)

// Rider is one mountable rider service.
type Rider interface {
	// Mount builds the middleware for one family mount.  family is the
	// ridden listener's descriptor protocol name (config.Proto*); mount
	// carries that entry's settings.  Riders whose state was constructed
	// ahead (the ODoH Service bakes mode/paths into its per-family state)
	// read nothing from mount; a settings-driven rider would.
	Mount(family string, mount *config.RiderMount) (func(http.Handler) http.Handler, error)
}

// MountRiders resolves one listener entry's riders[] against a wiring-local
// registry, in entry order — the returned slice wraps the family stack
// first-entry-outermost.  A rider mounted twice on one listener would wrap
// the stack twice (double routing/double error handling), so duplicates are
// rejected.
func MountRiders(registry map[string]Rider, l *config.ListenerConfig, family string) ([]func(http.Handler) http.Handler, error) {
	out := make([]func(http.Handler) http.Handler, 0, len(l.Riders))
	seen := make(map[string]bool, len(l.Riders))
	for i := range l.Riders {
		name := l.Riders[i].Name
		if seen[name] {
			return nil, fmt.Errorf("listeners[%s]: rider %q mounted more than once", l.Proto, name)
		}
		seen[name] = true
		r, ok := registry[name]
		if !ok {
			return nil, fmt.Errorf("listeners[%s]: unknown rider %q", l.Proto, name)
		}
		mw, err := r.Mount(family, &l.Riders[i])
		if err != nil {
			return nil, fmt.Errorf("listeners[%s] rider %s: %w", l.Proto, name, err)
		}
		out = append(out, mw)
	}
	return out, nil
}
