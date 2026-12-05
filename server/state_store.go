// Unified multi-namespace state file (features.state_file): opening the
// shared store, legacy per-module state import, shutdown close, and the
// single-pass compaction behind the state maintenance.
package server

import (
	"cmp"
	"context"
	"os"
	"slices"
	"zjdns/config"
	"zjdns/internal/log"
	"zjdns/internal/spillfile"
	"zjdns/internal/statestore"
	"zjdns/internal/ttl"
)

// unifiedNS holds the per-module namespace views over the unified state
// file (zero value in legacy per-module state-file mode).
type unifiedNS struct {
	cache      *statestore.Namespace
	latency    *statestore.Namespace
	delegation *statestore.Namespace
	dnscrypt   *statestore.Namespace
}

// legacyImportedSuffix marks a legacy per-module state file whose content
// has been imported into the unified state file.
const legacyImportedSuffix = ".imported"

// initUnifiedState opens the unified multi-namespace state file and imports
// the legacy per-module state files into it, before the module warm-ups
// read the namespaces.  On an open failure the unified mode is skipped —
// the legacy per-module state files stay active.
func (s *Server) initUnifiedState(cfg *config.ServerConfig) {
	path := cfg.Server.Features.UnifiedStateFile()
	if path == "" {
		return
	}
	store, err := statestore.Open(path)
	if err != nil {
		log.Warnf("SERVER: unified state file open failed (legacy per-module state files stay active): %v", err)
		return
	}
	cacheNS, err := store.Namespace(statestore.NamespaceCache)
	if err != nil {
		s.abandonUnifiedState(store, err)
		return
	}
	latencyNS, err := store.Namespace(statestore.NamespaceLatency)
	if err != nil {
		s.abandonUnifiedState(store, err)
		return
	}
	delegationNS, err := store.Namespace(statestore.NamespaceDelegation)
	if err != nil {
		s.abandonUnifiedState(store, err)
		return
	}
	dnscryptNS, err := store.Namespace(statestore.NamespaceDNSCrypt)
	if err != nil {
		s.abandonUnifiedState(store, err)
		return
	}
	s.stateStore = store
	s.stateNS = unifiedNS{
		cache:      cacheNS,
		latency:    latencyNS,
		delegation: delegationNS,
		dnscrypt:   dnscryptNS,
	}

	// Legacy import sequence (internal/statestore/MIGRATION.md): each
	// legacy file is imported once and renamed on success — a crash
	// mid-import keeps the source and the next start retries.
	importLegacyV2(store, statestore.NamespaceCache, s.legacyPath(cfg.Server.Features.CacheStateFile(), path))
	importLegacyV2(store, statestore.NamespaceLatency, s.legacyPath(cfg.Server.Features.LatencyStateFile(), path))
	importLegacyV2(store, statestore.NamespaceDelegation, s.legacyPath(cfg.Server.Features.DelegationStateFile(), path))
	importLegacyDNSCrypt(store, s.legacyPath(cfg.Server.Certificate.DNSCrypt.StateFile, path))
	log.Infof("SERVER: unified state file ready: %s", path)
}

// legacyPath returns the legacy state path for import, "" when unset or
// pointing at the unified file itself (a misconfiguration that would
// otherwise self-import every start).
func (s *Server) legacyPath(legacy, unified string) string {
	if legacy == unified {
		return ""
	}
	return legacy
}

// abandonUnifiedState releases a store whose namespace wiring failed
// (unreachable with the canonical namespace constants — kept for the
// defensive error checks above).
func (s *Server) abandonUnifiedState(store *statestore.Store, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), config.DefaultShutdownTimeout)
	defer cancel()
	if cerr := store.Close(ctx); cerr != nil {
		log.Warnf("SERVER: unified state close after namespace error: %v", cerr)
	}
	log.Warnf("SERVER: unified state file disabled: %v", err)
}

// importLegacyV2 imports one legacy per-module spillfile v2 store into the
// given namespace and renames the source with legacyImportedSuffix on
// success; an import error keeps the file for the next start's retry.  A
// not-yet-existing legacy file is skipped (opening it would create it
// empty).
func importLegacyV2(store *statestore.Store, ns, path string) {
	if path == "" {
		return
	}
	if _, err := os.Stat(path); err != nil {
		return // no legacy state yet — nothing to import
	}
	n, err := statestore.ImportV2(store, ns, path)
	if err != nil {
		log.Warnf("SERVER: legacy %s state import from %s failed (kept for retry): %v", ns, path, err)
		return
	}
	if err := os.Rename(path, path+legacyImportedSuffix); err != nil {
		log.Warnf("SERVER: legacy %s state rename for %s failed: %v", ns, path, err)
		return
	}
	log.Infof("SERVER: imported %d legacy %s records from %s", n, ns, path)
}

// importLegacyDNSCrypt imports the legacy DNSCrypt identity file into the
// unified state file's dnscrypt namespace (same rename-on-success contract
// as importLegacyV2).
func importLegacyDNSCrypt(store *statestore.Store, path string) {
	if path == "" {
		return
	}
	imported, err := statestore.ImportDNSCryptState(store, path)
	if err != nil {
		log.Warnf("SERVER: legacy dnscrypt state import from %s failed (kept for retry): %v", path, err)
		return
	}
	if !imported {
		return // no legacy state yet
	}
	if err := os.Rename(path, path+legacyImportedSuffix); err != nil {
		log.Warnf("SERVER: legacy dnscrypt state rename for %s failed: %v", path, err)
		return
	}
	log.Infof("SERVER: imported legacy dnscrypt state from %s", path)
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
// cap) — the multi-namespace equivalent of compactSpill plus the resolver's
// delegation compaction.  Rewrites only when some namespace's expired
// records dominate (> 50%) or exceed its cap.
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
	if !triggered {
		return
	}
	if err := store.Compact(func(name, key string, _ int64, _ int) bool {
		set, known := keep[name]
		if !known {
			return false // unknown namespace — unreachable via any view; drop
		}
		return set == nil || set[key] // keep-all sentinel or explicit set
	}); err != nil {
		log.Warnf("SERVER: unified state compact failed: %v", err)
	}
}
