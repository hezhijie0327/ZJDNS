package spillfile

import (
	"context"
	"sync"
	"sync/atomic"
	"time"
	"zjdns/internal/log"

	zdnsutil "zjdns/internal/dnsutil"
)

// AsyncWriter drains spill writes on a dedicated goroutine.
//
// lrumap invokes OnEvict synchronously under the map mutex, which every
// Get/Set of that cache needs — a direct Store.Put there performed a
// WriteAt (and could queue behind a whole-file Compact) while the cache was
// frozen for the IO duration.  Enqueue is non-blocking and
// O(1); the single writer preserves per-key ordering because the enqueue
// happens under the same map mutex that ordered the evictions.
//
// Entries are re-derivable from upstream, so overflow drops the NEWEST
// eviction (bounded queue, counted) rather than blocking the caller.
type AsyncWriter struct {
	store   putStore
	ch      chan putRequest
	done    chan struct{}
	dropped atomic.Int64

	mu     sync.RWMutex
	closed bool
	failed atomic.Int64
}

// putStore is the write surface the drain goroutine needs — an interface
// seam so tests can inject a failing/panicking store without touching
// production callers (the concrete *Store satisfies it).
type putStore interface {
	Put(key string, ts int64, ttl int, validated bool, wire []byte) error
}

// putRequest is one queued Store.Put (barrier == nil) or a drain barrier
// (key/ts/... ignored): the single drain goroutine processes requests in
// channel order, so a completed barrier proves every earlier write landed.
type putRequest struct {
	key       string
	ts        int64
	ttl       int
	validated bool
	wire      []byte
	barrier   chan struct{}
}

// DefaultAsyncQueueLen bounds the enqueue buffer.  At the ~500 B average
// record this is ~2 MB of in-flight wire data per tier.
const DefaultAsyncQueueLen = 4096

// drainRetryInterval paces the queue-full retry loop in Drain.
const drainRetryInterval = time.Millisecond

// NewAsyncWriter starts the writer goroutine for store.  The goroutine owns
// done; Close joins it.  Tests inject a panicking/failing store through
// newAsyncWriter (the putStore seam — the test's panicOnKeyStore wrapper);
// the store must be in place BEFORE the goroutine starts, never assigned
// after.
func NewAsyncWriter(store *Store) *AsyncWriter {
	return newAsyncWriter(store)
}

// newAsyncWriter is the construction seam taking any putStore.
func newAsyncWriter(store putStore) *AsyncWriter {
	w := &AsyncWriter{
		store: store,
		ch:    make(chan putRequest, DefaultAsyncQueueLen),
		done:  make(chan struct{}),
	}
	go w.loop()
	return w
}

// Enqueue queues one write; false when the queue is full (dropped) or the
// writer is closed.  Never blocks — safe to call under a lrumap mutex.
func (w *AsyncWriter) Enqueue(key string, ts int64, ttl int, validated bool, wire []byte) bool {
	w.mu.RLock()
	defer w.mu.RUnlock()
	if w.closed {
		return false
	}
	select {
	case w.ch <- putRequest{key: key, ts: ts, ttl: ttl, validated: validated, wire: wire}:
		return true
	default:
		w.dropped.Add(1)
		return false
	}
}

// loop is the single drain goroutine.
func (w *AsyncWriter) loop() {
	defer close(w.done)
	for req := range w.ch {
		w.process(req)
	}
}

// process handles one write under a per-request recover: a panic on one
// corrupted record must not kill the drain goroutine — a dead loop leaves
// closed=false while Enqueue keeps succeeding into a queue nobody drains
// (silent drops once full, Drain barriers stuck on ctx).  HandlePanic
// samples the report (first Warn, repeats Debug).
func (w *AsyncWriter) process(req putRequest) {
	defer zdnsutil.HandlePanic("spill async writer")
	if req.barrier != nil {
		// The barrier proves everything before it was handed to the store —
		// close it on the way out so a panicking barrierless predecessor's
		// recovery (same-loop, next request) has happened first.
		close(req.barrier)
		return
	}
	if err := w.store.Put(req.key, req.ts, req.ttl, req.validated, req.wire); err != nil {
		// Sampled Warn: persistence loss must be visible at the default
		// level, but disk-full fires at full eviction rate — first and
		// then every 1024th failure.  STATE, not CACHE: one writer serves
		// every namespace of the unified state file.
		if n := w.failed.Add(1); n == 1 || n%1024 == 0 {
			log.Warnf("STATE: spill write failed: %v (failures=%d, queue-drops=%d) — disk tier degraded", err, n, w.dropped.Load())
		}
	}
}

// Drain waits until every write enqueued before the call has been handed to
// the store, WITHOUT closing the writer — later Enqueues stay valid.  Bounded
// by ctx.  Implemented as an in-band barrier: the single drain goroutine
// processes requests in order, so a completed barrier proves the queue is
// empty.  A writer already closed by Close returns immediately (Close drains
// as part of joining the goroutine).
func (w *AsyncWriter) Drain(ctx context.Context) {
	barrier := make(chan struct{})
	for {
		// The enqueue attempt holds the read lock like Enqueue's send — a
		// concurrent Close (write lock) can only close the channel after the
		// barrier is in the queue, where the goroutine still completes it.
		w.mu.RLock()
		if w.closed {
			w.mu.RUnlock()
			return
		}
		select {
		case w.ch <- putRequest{barrier: barrier}:
			w.mu.RUnlock()
			select {
			case <-barrier:
			case <-ctx.Done():
			}
			return
		default:
			w.mu.RUnlock()
		}
		// Queue full — let the goroutine catch up, then retry.
		select {
		case <-ctx.Done():
			return
		case <-time.After(drainRetryInterval):
		}
	}
}

// Close drains the queue and joins the writer.  Idempotent; bounded by ctx
// (pass a timeout — a stalled disk must not hang shutdown indefinitely).
func (w *AsyncWriter) Close(ctx context.Context) {
	w.mu.Lock()
	if !w.closed {
		w.closed = true
		close(w.ch)
	}
	w.mu.Unlock()
	select {
	case <-w.done:
	case <-ctx.Done():
	}
}
