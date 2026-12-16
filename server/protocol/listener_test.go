// Supervisor shutdown-sweep semantics: one failing listener must not strand
// the rest of the priority table.

package protocol

import (
	"context"
	"errors"
	"testing"
)

// shutdownProbeListener records whether Shutdown ran and can fail on demand.
type shutdownProbeListener struct {
	name string
	err  error
	ran  *bool
}

func (l *shutdownProbeListener) Name() string { return l.name }

func (l *shutdownProbeListener) Start(context.Context) error { return nil }

func (l *shutdownProbeListener) Shutdown(context.Context) error {
	*l.ran = true
	return l.err
}

// TestSupervisorShutdownSweepsAllListeners pins the best-effort sweep: the
// first failing listener must not abort the priority table — later listeners
// still shut down, every failure is joined into the returned error.
func TestSupervisorShutdownSweepsAllListeners(t *testing.T) {
	var badRan, goodRan bool
	failure := errors.New("drain timed out")
	lv := []Listener{
		&shutdownProbeListener{name: "bad", err: failure, ran: &badRan},
		&shutdownProbeListener{name: "good", ran: &goodRan},
	}
	s := NewSupervisor(lv, []string{"bad", "good"})

	err := s.Shutdown(context.Background())
	if err == nil {
		t.Fatal("Shutdown returned nil, want the joined listener failure")
	}
	if !errors.Is(err, failure) {
		t.Fatalf("error = %v, want the wrapped listener failure", err)
	}
	if !badRan {
		t.Error("failing listener's Shutdown did not run")
	}
	if !goodRan {
		t.Fatal("Shutdown aborted the sweep — the listener after the failing one never shut down")
	}

	// Idempotence survives the error path.
	if err := s.Shutdown(context.Background()); err != nil {
		t.Fatalf("second Shutdown = %v, want nil (idempotent)", err)
	}
}
