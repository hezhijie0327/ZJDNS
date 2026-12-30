// Package statestore provides a single-file, multi-namespace persistent
// state store for the server's disk-backed state (cache entries, latency
// samples, delegation snapshots, DNSCrypt identity).  It wraps one
// spillfile.Store — sorted blocks + tail append log + atomic compaction —
// and hands every module a Namespace view: record keys are stored as
// "ns\x00origKey", so one namespace's records cluster in the sorted order
// and namespaces are isolated by construction.  All namespaces share one
// file handle, one async writer, and spillfile's per-store miss memo; the
// on-disk format is spillfile v2 unchanged.
//
// Allocation note (hot path): Get/Put/Indexed/Enqueue concatenate the
// namespace prefix with the key — one small string allocation per call.
// Reusing a buffer is not possible: spillfile retains key strings (tail
// map, miss memo), so a recycled backing array would corrupt retained
// entries.  The concat cost sits on top of spillfile.Get's own []byte(key)
// conversion; BenchmarkNamespaceGetHit / BenchmarkNamespacePut quantify it
// against the native spillfile benchmarks.
package statestore

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"zjdns/internal/spillfile"
)

// Store wraps a single spillfile.Store shared by all namespaces.
type Store struct {
	inner  *spillfile.Store
	writer *spillfile.AsyncWriter
}

// Namespace is one module's logical view over the shared store.  Every
// method prefixes/strips the namespace prefix, so module code sees only its
// own keys.  Safe for concurrent use — the underlying spillfile.Store is.
type Namespace struct {
	store  *Store
	prefix string // name + nsSep — prepended to every key
}

// Writer enqueues prefixed writes into the shared async writer.  Dropped
// counts and queue semantics are the spillfile.AsyncWriter's.
type Writer struct {
	inner  *spillfile.AsyncWriter
	prefix string
}

// Canonical namespace names, one per consumer module.
const (
	// NamespaceCache holds cache entries (keys as encoded by cacheKey.encode).
	NamespaceCache = "cache"
	// NamespaceLatency holds upstream latency samples.
	NamespaceLatency = "latency"
	// NamespaceDelegation holds zone-cut delegation snapshots.
	NamespaceDelegation = "delegation"
	// NamespaceDNSCrypt holds the DNSCrypt identity + cert windows blob.
	NamespaceDNSCrypt = "dnscrypt"
	// NamespaceTrustAnchor holds the RFC 5011 managed trust anchor store.
	NamespaceTrustAnchor = "trustanchor"
)

// DNSCryptStateKey is the single record key under NamespaceDNSCrypt.
const DNSCryptStateKey = "state"

// nsSep joins the namespace name and the module key.  Namespace names never
// contain it (enforced by Store.Namespace), so the first occurrence in a
// stored key splits it back — module keys may contain further nsSep bytes
// (cache keys do).
const nsSep = "\x00"

// canonicalNamespaces is the closed vocabulary of namespace names this
// store serves.  A record keyed under anything else is unreachable via any
// view: foreign, hand-crafted or corrupt data.  Compaction drops it — the
// keep-all rule protects KNOWN namespaces whose view wiring lags, never
// foreign data that would otherwise occupy the tail map and disk forever.
var canonicalNamespaces = map[string]bool{
	NamespaceCache:       true,
	NamespaceLatency:     true,
	NamespaceDelegation:  true,
	NamespaceDNSCrypt:    true,
	NamespaceTrustAnchor: true,
}

// Open opens (or creates) the unified state file at path and starts the
// shared async writer.  A foreign or corrupt file returns an error — the
// caller should treat the store as unusable rather than overwrite a
// possibly-salvageable file.
func Open(path string) (*Store, error) {
	inner, err := spillfile.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	return &Store{inner: inner, writer: spillfile.NewAsyncWriter(inner)}, nil
}

// Namespace returns the view for name.  The name must be one of the
// canonical namespace names — a view outside the closed vocabulary would
// write records the next Compact silently drops (the vocabulary gate), so
// the trap is a construction error rather than silent data loss.  Namespace
// views are stateless; two views for the same name are interchangeable.
func (s *Store) Namespace(name string) (*Namespace, error) {
	if name == "" {
		return nil, errors.New("namespace name must not be empty")
	}
	if strings.Contains(name, nsSep) {
		return nil, fmt.Errorf("namespace name must not contain %q", nsSep)
	}
	if !canonicalNamespaces[name] {
		return nil, fmt.Errorf("namespace %q is not one of the canonical names (cache, latency, delegation, dnscrypt, trustanchor)", name)
	}
	return &Namespace{store: s, prefix: name + nsSep}, nil
}

// Compact rewrites the file keeping exactly the records for which keep
// returns true, atomically (see spillfile.Store.Compact).  Keep receives the
// namespace name and the module key (prefix stripped) and runs without any
// lock held; it must not call back into the store.  Records without a valid
// namespace prefix, and records under a namespace outside the canonical
// vocabulary, are unreachable via any view and are dropped.
func (s *Store) Compact(keep func(ns, key string, ts int64, ttl int) bool) error {
	return s.inner.Compact(func(fullKey string, ts int64, ttl int) bool {
		ns, key, ok := splitNsKey(fullKey)
		if !ok || !canonicalNamespaces[ns] {
			return false
		}
		return keep(ns, key, ts, ttl)
	})
}

// Flush fsyncs the file.  Records still queued in the async writer are not
// covered — Close drains the writer before flushing.
func (s *Store) Flush() error {
	return s.inner.Flush()
}

// Close drains the shared async writer (bounded by ctx — pass a timeout, a
// stalled disk must not hang shutdown) and closes the store.
func (s *Store) Close(ctx context.Context) error {
	s.writer.Close(ctx)
	return s.inner.Close()
}

// Get returns the record for key (see spillfile.Store.Get).  The returned
// wire is owned by the caller.
func (n *Namespace) Get(key string) (ts int64, ttl int, validated bool, wire []byte, ok bool) {
	return n.store.inner.Get(n.prefix + key)
}

// Put stores one record under key (see spillfile.Store.Put).
func (n *Namespace) Put(key string, ts int64, ttl int, validated bool, wire []byte) error {
	return n.store.inner.Put(n.prefix+key, ts, ttl, validated, wire)
}

// Delete removes key.  The physical record stays on disk until the next
// Compact.
func (n *Namespace) Delete(key string) {
	n.store.inner.Delete(n.prefix + key)
}

// Clear removes every record in the namespace.  The file is not truncated
// (other namespaces share it) — records become
// tombstones that the next Compact reclaims.  A record Put concurrently with
// Clear may survive (the snapshot it raced against predates the Put).
func (n *Namespace) Clear() {
	for _, e := range n.Entries() {
		n.Delete(e.Key)
	}
}

// Indexed reports whether the namespace holds a record for key with exactly
// the given timestamp.
func (n *Namespace) Indexed(key string, ts int64) bool {
	return n.store.inner.Indexed(n.prefix+key, ts)
}

// Entries returns a snapshot of the namespace's records with the prefix
// stripped from keys (unordered).
func (n *Namespace) Entries() []spillfile.Entry {
	var out []spillfile.Entry
	for _, e := range n.store.inner.Entries() {
		rest, ok := strings.CutPrefix(e.Key, n.prefix)
		if !ok {
			continue
		}
		e.Key = rest
		out = append(out, e)
	}
	return out
}

// Warm selects the newest topN records of this namespace (keep filters
// stale/unwanted ones), reads their wires, and returns them ordered
// coldest-first; the second return is the number of live (keep-passing)
// records — the spillfile.Store.Warm contract scoped to one namespace.
//
// Selection runs over the Entries snapshot because the topN cut must happen
// per namespace (spillfile.Warm selects across all namespaces and would let
// a dominant namespace starve this one), so memory is O(live records in this
// namespace) rather than spillfile's O(topN) heap.  Wire reads go through
// Get — one block pread per record — acceptable on the startup warm-up path.
func (n *Namespace) Warm(topN int, keep func(ts int64, ttl int) bool) (entries []spillfile.WarmEntry, live int) {
	if topN < 0 {
		topN = 0
	}
	snapshot := n.Entries()
	kept := make([]spillfile.Entry, 0, len(snapshot))
	for _, e := range snapshot {
		if !keep(e.Ts, e.Ttl) {
			continue
		}
		live++
		kept = append(kept, e)
	}
	// Newest topN win the cut, then coldest-first for LRU insertion.
	slices.SortFunc(kept, func(a, b spillfile.Entry) int { return cmp.Compare(b.Ts, a.Ts) })
	if topN > 0 && len(kept) > topN {
		kept = kept[:topN]
	}
	slices.SortFunc(kept, func(a, b spillfile.Entry) int { return cmp.Compare(a.Ts, b.Ts) })
	entries = make([]spillfile.WarmEntry, 0, len(kept))
	for _, e := range kept {
		_, _, _, wire, ok := n.Get(e.Key)
		if !ok {
			continue // unreadable — drop rather than hand out a zero wire
		}
		entries = append(entries, spillfile.WarmEntry{Key: e.Key, Ts: e.Ts, Ttl: e.Ttl, Validated: e.Validated, Wire: wire})
	}
	return entries, live
}

// AsyncWriter returns the namespace-scoped view of the shared async writer:
// Enqueue prefixes keys automatically; Dropped is the shared count.
func (n *Namespace) AsyncWriter() *Writer {
	return &Writer{inner: n.store.writer, prefix: n.prefix}
}

// Enqueue queues one prefixed write; false when the queue is full or the
// writer is closed.  Never blocks.
func (w *Writer) Enqueue(key string, ts int64, ttl int, validated bool, wire []byte) bool {
	return w.inner.Enqueue(w.prefix+key, ts, ttl, validated, wire)
}

// Drain waits until every write enqueued across all namespaces has been
// handed to the store, WITHOUT closing the shared writer (bounded by ctx —
// pass a timeout, a stalled disk must not hang shutdown).  Later Enqueues
// stay valid; the owner's Close drains once more before closing the store.
func (w *Writer) Drain(ctx context.Context) {
	w.inner.Drain(ctx)
}

// Dropped reports how many writes across all namespaces overflowed the
// shared queue so far.
func (w *Writer) Dropped() int64 { return w.inner.Dropped() }

// splitNsKey splits a stored key back into namespace and module key: the
// first nsSep is the boundary (namespace names never contain nsSep).  ok is
// false for keys without a valid prefix.
func splitNsKey(full string) (ns, key string, ok bool) {
	ns, key, found := strings.Cut(full, nsSep)
	return ns, key, found && ns != ""
}
