// The transport catalog: line packages register their protocols here at
// init time, the Stack resolves upstream lines through it.  Registration is
// compile-time (each line package is imported by the wiring) — no runtime
// plugin loading, no reflection; adding a line is a new package with one
// init block.

package transport

import (
	"sort"
	"sync"
)

// Factory builds one line's Transport from the shared Deps.  Factories are
// invoked once per Stack build; a package registering several names from
// one underlying client memoizes that client across its factories (sync.Once
// keyed by the Deps pointer).
type Factory func(*Deps) (Transport, error)

var (
	regMu   sync.RWMutex
	catalog = map[string]Factory{}
)

// Register adds a line to the catalog.  Call from init only; duplicate
// names are a programming error.
func Register(name string, f Factory) {
	if name == "" || f == nil {
		panic("transport: Register with empty name or nil factory")
	}
	regMu.Lock()
	defer regMu.Unlock()
	if _, dup := catalog[name]; dup {
		panic("transport: duplicate registration for " + name)
	}
	catalog[name] = f
}

// Lookup returns the factory for a line name.
func Lookup(name string) (Factory, bool) {
	regMu.RLock()
	defer regMu.RUnlock()
	f, ok := catalog[name]
	return f, ok
}

// Names returns the registered line names, sorted.
func Names() []string {
	regMu.RLock()
	defer regMu.RUnlock()
	out := make([]string, 0, len(catalog))
	for name := range catalog {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}
