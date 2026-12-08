// The recursive line: the built-in walker (server/resolver) exposed as a
// catalog entry.  The resolver's dispatch handles recursive upstreams
// directly today (handleRecursiveQuery — the walk is a resolution mode,
// not a per-query line); this line keeps the catalog complete and the
// integration point explicit.

package transport

import (
	"context"
	"errors"
	"zjdns/config"
)

type recursiveLine struct{}

// errRecursiveNotWired marks a recursive query reaching the Stack before
// the wiring injected the walker (or through a path that bypasses the
// resolver dispatch) — a routing bug, never a network condition.
var errRecursiveNotWired = errors.New("recursive line not wired")

func (recursiveLine) Exchange(ctx context.Context, q *Query) (*Response, error) {
	return &Response{Protocol: config.ProtoRecursive}, errRecursiveNotWired
}

func init() {
	Register(config.ProtoRecursive, func(*Deps) (Transport, error) {
		return recursiveLine{}, nil
	})
}
