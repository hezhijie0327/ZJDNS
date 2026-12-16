// The inbound side of the unified model: every protocol listener implements
// one interface, riders mount onto HTTP-family stacks, and the Supervisor
// owns start ordering and the explicit shutdown priority.  The assembly
// (which listeners exist, which ports demux) is derived from the config
// protocol descriptor table (config.ProtocolDescriptor), never hardcoded.

package protocol

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"zjdns/internal/log"
)

// Listener is one inbound protocol server.  Start blocks until ctx is
// cancelled or a fatal error occurs (the Supervisor runs each Start in the
// lifecycle errgroup); Shutdown drains and closes everything the listener
// owns.  Handlers and riders are injected at construction — Start carries
// no arguments, so every listener is built fully formed.
type Listener interface {
	// Name returns the protocol descriptor name (config.ProtocolDescriptor).
	Name() string
	Start(ctx context.Context) error
	Shutdown(ctx context.Context) error
}

// Rider mounts one middleware onto an HTTP-family listener's handler stack
// (DoH, DoH3, HTTP-over-TLCP, the standalone ODoH listener).  The listener
// never learns what the rider serves.
type RiderMiddleware func(http.Handler) http.Handler

// Supervisor runs a fixed set of listeners: Start fans every Start into one
// errgroup, Shutdown walks the explicit shutdown priority — registration
// order is start order, shutdown order is a separate table because teardown
// precedence is a protocol constraint (the shared-port demux must stop
// before the TLS family it feeds, or in-flight QUIC handshakes deadlock).
type Supervisor struct {
	mu        sync.Mutex
	listeners []Listener
	// shutdownOrder lists listener names in shutdown precedence; names
	// absent from the list shut down last in registration order.
	shutdownOrder []string

	started  bool
	shutDown bool
}

// NewSupervisor assembles the lifecycle: listeners in start order, names in
// shutdown precedence.
func NewSupervisor(listeners []Listener, shutdownOrder []string) *Supervisor {
	return &Supervisor{listeners: listeners, shutdownOrder: shutdownOrder}
}

// Start launches every listener; it blocks until ctx is cancelled or the
// first fatal listener error arrives, then returns that error.  Repeated
// Start is a programming error.
func (s *Supervisor) Start(ctx context.Context) error {
	s.mu.Lock()
	if s.started {
		s.mu.Unlock()
		panic("protocol: Supervisor.Start called twice")
	}
	s.started = true
	s.mu.Unlock()

	var wg sync.WaitGroup
	errCh := make(chan error, len(s.listeners))
	for _, l := range s.listeners {
		wg.Add(1)
		go func(l Listener) {
			defer wg.Done()
			if err := l.Start(ctx); err != nil && ctx.Err() == nil {
				errCh <- err
			}
		}(l)
	}

	select {
	case <-ctx.Done():
		wg.Wait()
		return nil
	case err := <-errCh:
		// First fatal error: stop the world and surface the cause.
		_ = s.Shutdown(context.Background())
		wg.Wait()
		return err
	}
}

// Shutdown drains listeners in shutdown precedence: named listeners first,
// the rest in registration order.  Best-effort sweep: one failing listener
// never strands the rest of the priority table (an already-closed resource
// is the intended end state of a close sweep) — every failure is logged at
// Warn with the listener name and all are joined into the returned error.
func (s *Supervisor) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	if s.shutDown {
		s.mu.Unlock()
		return nil
	}
	s.shutDown = true
	s.mu.Unlock()
	var errs []error
	for _, name := range s.order() {
		for _, l := range s.listeners {
			if l.Name() != name {
				continue
			}
			if err := l.Shutdown(ctx); err != nil {
				log.Warnf("SERVER: listener %s shutdown failed: %v", name, err)
				errs = append(errs, fmt.Errorf("listener %s: %w", name, err))
			}
		}
	}
	return errors.Join(errs...)
}

// order resolves the full shutdown sequence: named precedence first, then
// every unlisted listener in registration order.
func (s *Supervisor) order() []string {
	seq := make([]string, 0, len(s.listeners))
	seen := make(map[string]bool, len(s.listeners))
	for _, name := range s.shutdownOrder {
		seq = append(seq, name)
		seen[name] = true
	}
	for _, l := range s.listeners {
		if !seen[l.Name()] {
			seq = append(seq, l.Name())
			seen[l.Name()] = true
		}
	}
	return seq
}
