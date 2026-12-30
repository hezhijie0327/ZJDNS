// Unified multi-namespace state file (features.state_file): opening the
// shared store, shutdown close, and the single-pass compaction behind the
// state maintenance.
package server

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"zjdns/config"
	"zjdns/internal/log"
	"zjdns/internal/spillfile"
	"zjdns/internal/statestore"
	"zjdns/internal/ttl"
)

// unifiedNS holds the per-module namespace views over the unified state
// file (zero value when no state file is configured — every module then
// runs memory-only).
type unifiedNS struct {
	cache      *statestore.Namespace
	latency    *statestore.Namespace
	delegation *statestore.Namespace
	dnscrypt   *statestore.Namespace
	anchor     *statestore.Namespace
}

// initUnifiedState opens the unified multi-namespace state file and wires
// the per-module namespace views, before the module warm-ups read them.
// On an open failure the server keeps running memory-only.
func (s *Server) initUnifiedState(cfg *config.ServerConfig) {
	path := cfg.Server.Features.StateFile
	if path == "" {
		return
	}
	store, err := statestore.Open(path)
	if err != nil {
		log.Warnf("SERVER: unified state file open failed (disk persistence disabled): %v", err)
		return
	}
	// The canonical namespace constants are valid by construction — a
	// Namespace error here is unreachable; fold the checks into one.
	cacheNS, err1 := store.Namespace(statestore.NamespaceCache)
	latencyNS, err2 := store.Namespace(statestore.NamespaceLatency)
	delegationNS, err3 := store.Namespace(statestore.NamespaceDelegation)
	dnscryptNS, err4 := store.Namespace(statestore.NamespaceDNSCrypt)
	anchorNS, err5 := store.Namespace(statestore.NamespaceTrustAnchor)
	if err := errors.Join(err1, err2, err3, err4, err5); err != nil {
		ctx, cancel := context.WithTimeout(context.Background(), config.DefaultShutdownTimeout)
		defer cancel()
		if cerr := store.Close(ctx); cerr != nil {
			log.Warnf("SERVER: unified state namespace close failed after the store close failed: %v", cerr)
		}
		log.Warnf("SERVER: unified state file disabled: %v", err)
		return
	}
	s.stateStore = store
	s.stateNS = unifiedNS{
		cache:      cacheNS,
		latency:    latencyNS,
		delegation: delegationNS,
		dnscrypt:   dnscryptNS,
		anchor:     anchorNS,
	}
	log.Infof("SERVER: unified state file ready: %s", path)
}

// closeUnifiedState drains the shared async writer and closes the unified
// state file (bounded — a stalled disk must not hang shutdown).
func (s *Server) closeUnifiedState() {
	ctx, cancel := context.WithTimeout(context.Background(), config.DefaultShutdownTimeout)
	defer cancel()
	if err := s.stateStore.Close(ctx); err != nil {
		log.Warnf("SERVER: unified state close failed: %v", err)
	}
}

// compactUnifiedState rewrites the unified state file in a single pass,
// keeping every namespace's fresh records (newest first within its disk
// cap).  Rewrites only when some namespace's expired records dominate
// (> 50%) or exceed its cap.
func compactUnifiedState(store *statestore.Store, ns unifiedNS, cacheCap, latencyCap, delegationCap int) {
	serve := func(ts int64, entryTTL int) bool {
		return ttl.CanServeExpired(ts, entryTTL, config.DefaultStaleMaxAge)
	}
	delegFresh := func(ts int64, entryTTL int) bool { return !ttl.IsExpired(ts, entryTTL) }
	// keep maps each namespace to the records it wants to survive the
	// rewrite; a nil set is the keep-all sentinel for a healthy namespace
	// (its records must survive another namespace's rewrite untouched).
	keep := make(map[string]map[string]bool, 3)
	triggered := false
	add := func(name string, view *statestore.Namespace, diskCap int, fresh func(ts int64, entryTTL int) bool) {
		if view == nil {
			return
		}
		entries := view.Entries()
		if len(entries) == 0 {
			// Empty snapshot — still register the keep-all sentinel: records
			// the async writer flushes between this snapshot and the rewrite
			// must survive (an empty view must not opt the namespace out of
			// the keep callback).
			keep[name] = nil
			return
		}
		expired := 0
		for _, e := range entries {
			if !fresh(e.Ts, e.Ttl) {
				expired++
			}
		}
		if expired*2 <= len(entries) && (diskCap <= 0 || len(entries) <= diskCap) {
			keep[name] = nil // healthy — nothing worth rewriting
			return
		}
		triggered = true
		// Newest-first traversal — the disk cap keeps the newest fresh
		// records.
		slices.SortFunc(entries, func(a, b spillfile.Entry) int { return cmp.Compare(b.Ts, a.Ts) })
		set := make(map[string]bool, len(entries))
		for _, e := range entries {
			if !fresh(e.Ts, e.Ttl) { // past window — drop
				continue
			}
			if diskCap > 0 && len(set) >= diskCap {
				break
			}
			set[e.Key] = true
		}
		keep[name] = set
	}
	add(statestore.NamespaceCache, ns.cache, cacheCap, serve)
	add(statestore.NamespaceLatency, ns.latency, latencyCap, serve)
	add(statestore.NamespaceDelegation, ns.delegation, delegationCap, delegFresh)
	// The dnscrypt namespace holds the server identity + cert windows —
	// permanent records with no ts/ttl freshness semantics.  They must
	// survive every compaction: dropping them would mint a fresh identity
	// on the next restart and break certificate stability.
	if ns.dnscrypt != nil {
		keep[statestore.NamespaceDNSCrypt] = nil
	}
	// Same for the trust anchor namespace: the RFC 5011 store records are
	// permanent state (revocations must survive a rewrite — resurrecting a
	// revoked anchor would undo a security decision).
	if ns.anchor != nil {
		keep[statestore.NamespaceTrustAnchor] = nil
	}
	if !triggered {
		return
	}
	if err := store.Compact(func(name, key string, _ int64, _ int) bool {
		set, known := keep[name]
		if !known {
			// Canonical-but-unregistered namespace: default to KEEP (AUDIT
			// keep-all rule — compaction must never drop a KNOWN namespace
			// the keep map does not enumerate; a newly added namespace whose
			// view wiring lags this file must not lose its records.  Foreign
			// namespaces never reach here — the vocabulary gate drops them
			// before the callback runs).
			return true
		}
		return set == nil || set[key] // keep-all sentinel or explicit set
	}); err != nil {
		log.Warnf("SERVER: unified state compact failed: %v", err)
	}
}
