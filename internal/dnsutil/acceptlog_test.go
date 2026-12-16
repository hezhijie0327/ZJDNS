package dnsutil

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
	"zjdns/internal/log"
)

// TestAcceptStreak pins the accept-loop log discipline: a temporary error is
// Debug, any other error Warns once per failure streak (the loop keeps
// retrying — a sustained condition must not print a Warn per retry), and a
// successful accept re-arms the Warn.
func TestAcceptStreak(t *testing.T) {
	var buf bytes.Buffer
	prevLevel := log.Default.Level()
	log.Default.SetOutput(&buf)
	log.SetLevel(log.Debug)
	t.Cleanup(func() {
		log.SetLevel(prevLevel)
		log.Default.SetOutput(os.Stderr)
	})

	temporary := &net.OpError{Op: "accept", Net: "tcp", Err: os.ErrDeadlineExceeded}
	permanent := errors.New("accept tcp [::]:53: too many open files")
	var streak AcceptStreak

	streak.Failure("TLS", "DoT accept", temporary)
	streak.Failure("TLS", "DoT accept", temporary)
	if out := buf.String(); strings.Count(out, "WARN") != 0 || strings.Count(out, "DEBUG") != 2 ||
		!strings.Contains(out, "TLS: DoT accept failed (temporary): ") {
		t.Errorf("temporary failures = %q, want two Debug lines and no Warn", out)
	}

	buf.Reset()
	streak.Failure("PLAIN", "TCP accept", permanent)
	streak.Failure("PLAIN", "TCP accept", permanent)
	out := buf.String()
	if strings.Count(out, "WARN") != 1 || strings.Count(out, "DEBUG") != 1 {
		t.Errorf("repeated permanent failure = %q, want one Warn then Debug repeats", out)
	}
	if !strings.Contains(out, "PLAIN: TCP accept failed: accept tcp [::]:53: too many open files — retrying") {
		t.Errorf("the Warn must carry the error and the follow-up: %q", out)
	}

	// A successful accept ends the streak.
	streak.Success()
	buf.Reset()
	streak.Failure("PLAIN", "TCP accept", permanent)
	if out := buf.String(); strings.Count(out, "WARN") != 1 {
		t.Errorf("failure after a successful accept = %q, want a fresh Warn", out)
	}
}

// captureLogs routes the default logger into a buffer at Debug level for the
// test.
func captureLogs(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prevLevel := log.Default.Level()
	log.Default.SetOutput(&buf)
	log.SetLevel(log.Debug)
	t.Cleanup(func() {
		log.SetLevel(prevLevel)
		log.Default.SetOutput(os.Stderr)
	})
	return &buf
}

// TestIsTemporaryError_Errno: an interrupted syscall and fd exhaustion are
// transient in net's own classification — in the OpError/SyscallError chain a
// real accept returns them — so a flapping EMFILE never prints a Warn per
// cycle.  A permanent errno stays permanent.
func TestIsTemporaryError_Errno(t *testing.T) {
	acceptErr := func(errno syscall.Errno) error {
		return &net.OpError{Op: "accept", Net: "tcp", Err: &os.SyscallError{Syscall: "accept", Err: errno}}
	}
	for _, errno := range transientErrnos {
		if !IsTemporaryError(acceptErr(errno)) {
			t.Errorf("IsTemporaryError(%v) = false, want true", acceptErr(errno))
		}
	}
	if IsTemporaryError(acceptErr(syscall.EINVAL)) {
		t.Error("IsTemporaryError(EINVAL) = true, want false")
	}

	buf := captureLogs(t)
	var streak AcceptStreak
	streak.Failure("TLS", "DoT accept", acceptErr(transientErrnos[1]))
	streak.Success()
	streak.Failure("TLS", "DoT accept", acceptErr(transientErrnos[1]))
	if out := buf.String(); strings.Count(out, "WARN") != 0 || strings.Count(out, "DEBUG") != 2 {
		t.Errorf("fd exhaustion across a success = %q, want two Debug lines and no Warn", out)
	}
}

// TestReadStop: the error that ends a receive loop Warns with its follow-up;
// a closed socket is the shutdown path and stays Debug.
func TestReadStop(t *testing.T) {
	buf := captureLogs(t)
	ReadStop("PLAIN", "UDP read", net.ErrClosed)
	if out := buf.String(); strings.Count(out, "WARN") != 0 || strings.Count(out, "DEBUG") != 1 {
		t.Errorf("closed socket = %q, want one Debug line and no Warn", out)
	}
	buf.Reset()
	ReadStop("PLAIN", "UDP read", errors.New("boom"))
	if out := buf.String(); !strings.Contains(out, "WARN") || !strings.Contains(out, "PLAIN: UDP read failed: boom — read loop stopped") {
		t.Errorf("fatal read = %q, want one Warn naming the error and the follow-up", out)
	}
}

// TestReadRetry: a transient read retry logs at Debug and pauses for the
// retry delay; a cancelled context cuts the pause short.
func TestReadRetry(t *testing.T) {
	buf := captureLogs(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	ReadRetry(ctx, "DNSCRYPT", "UDP read", os.ErrDeadlineExceeded)
	if elapsed := time.Since(start); elapsed >= DefaultReadRetryDelay {
		t.Errorf("a cancelled context waited %v, want the pause cut short", elapsed)
	}
	if out := buf.String(); !strings.Contains(out, "DNSCRYPT: UDP read failed (temporary): ") || strings.Count(out, "WARN") != 0 {
		t.Errorf("retry log = %q, want one Debug line", out)
	}

	start = time.Now()
	ReadRetry(context.Background(), "DNSCRYPT", "UDP read", os.ErrDeadlineExceeded)
	if elapsed := time.Since(start); elapsed < DefaultReadRetryDelay/2 {
		t.Errorf("the retry returned after %v, want the full %v pause", elapsed, DefaultReadRetryDelay)
	}
}
