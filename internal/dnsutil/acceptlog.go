// Receive-loop failure logging: one implementation of the severity rule
// every accept loop and datagram read loop follows.

package dnsutil

import (
	"context"
	"errors"
	"net"
	"slices"
	"syscall"
	"time"
	"zjdns/internal/log"
)

// AcceptStreak turns an accept loop's failures into the project's log
// discipline.  A temporary error (timeout, EAGAIN) is Debug; any other Warns
// once per failure streak and is Debug for the retry repeats — the loop
// keeps retrying, and a sustained condition such as fd exhaustion must not
// print a Warn per retry.
type AcceptStreak struct {
	warned bool
}

// DefaultReadRetryDelay is how long a receive loop pauses after a transient
// read error: long enough that an error which never clears cannot spin the
// read shard at full CPU, short enough that a one-off interruption costs
// nothing a client can see.
const DefaultReadRetryDelay = 100 * time.Millisecond

// transientErrnos are the errnos Go classifies as temporary beyond the
// timeouts net.Error.Timeout already covers (syscall.Errno's own Temporary
// set): an interrupted syscall and file-descriptor exhaustion.  An accept
// under fd exhaustion is a sustained condition — it must read as Debug in
// the accept streak, never a Warn per cycle.
var transientErrnos = []syscall.Errno{syscall.EINTR, syscall.EMFILE, syscall.ENFILE}

// isTransientErrno reports whether errno is in the transient set.
func isTransientErrno(errno syscall.Errno) bool {
	return slices.Contains(transientErrnos, errno)
}

// Failure logs one accept failure under the canonical prefix and the
// loop's own noun (what: "TCP accept", "DoQ accept", ...).
func (a *AcceptStreak) Failure(prefix, what string, err error) {
	if IsTemporaryError(err) {
		if log.IsDebug() {
			log.Debugf("%s: %s failed (temporary): %v", prefix, what, err)
		}
		return
	}
	if !a.warned {
		a.warned = true
		log.Warnf("%s: %s failed: %v — retrying", prefix, what, err)
	} else if log.IsDebug() {
		log.Debugf("%s: %s failed: %v — retrying", prefix, what, err)
	}
}

// Success ends the failure streak: the next non-temporary failure Warns
// again.
func (a *AcceptStreak) Success() {
	a.warned = false
}

// ReadRetry answers a transient read error on a path that keeps reading:
// a Debug line (it is temporary by construction) and a pause of
// DefaultReadRetryDelay, cut short by ctx.
func ReadRetry(ctx context.Context, prefix, what string, err error) {
	if log.IsDebug() {
		log.Debugf("%s: %s failed (temporary): %v", prefix, what, err)
	}
	timer := time.NewTimer(DefaultReadRetryDelay)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
	}
}

// ReadStop logs the error that ends a receive loop for good.  A closed
// socket is the shutdown path and stays Debug; anything else costs the
// listener a read loop and Warns — once, because the loop returns.
func ReadStop(prefix, what string, err error) {
	if errors.Is(err, net.ErrClosed) {
		if log.IsDebug() {
			log.Debugf("%s: %s closed: %v", prefix, what, err)
		}
		return
	}
	log.Warnf("%s: %s failed: %v — read loop stopped", prefix, what, err)
}
