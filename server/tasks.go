package server

import (
	"context"
	"errors"
	"os"
	"os/signal"
	"syscall"
	"time"
	"zjdns/cache"
	"zjdns/config"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/log"
)

// startBackgroundTasks launches all background goroutines owned by the server.
func (s *Server) startBackgroundTasks() {
	s.startCookieRotation()
	s.startODoHKeyRotation()
	s.startECSRefresh()
	s.startTrustAnchorRefresh()
	s.startPrefetchCooldownCleanup()
	s.startDNSSECUpstreamProbe()
	s.startPoolReap()
	s.startStateMaintenance()
	s.setupSignalHandling()
}

// startTrustAnchorRefresh keeps the RFC 5011 §2.3 active refresh moving even
// on an idle resolver: when the tracker's queryInterval deadline passes, a
// root DNSKEY query goes through the normal pipeline whose validation hooks
// feed the managed anchor store (Resolver.RefreshRootAnchors).
func (s *Server) startTrustAnchorRefresh() {
	if s.dnsResolver == nil {
		return
	}
	s.runBackgroundTicker("trust anchor refresh", config.DefaultAnchorRefreshTick, func() {
		s.dnsResolver.RefreshRootAnchors(s.backgroundCtx)
	})
}

// startStateMaintenance periodically compacts the unified state file
// (dropping expired and over-cap records) and physically removes expired
// latency and delegation entries, when a state file is configured.  Spill
// records are written continuously on eviction, so no periodic save is
// needed — only compaction and expiry cleanup.
func (s *Server) startStateMaintenance() {
	if s.stateStore == nil {
		return
	}
	cc, ok := s.cacheStore.(*cache.Cache)
	if !ok {
		return
	}
	feats := s.config.Server.Features
	s.runBackgroundTicker("state maintenance", config.DefaultCacheSnapshotInterval, func() {
		// Entries, latency and delegations share one store, compacted in a
		// single pass per tick; the disk caps come from the config (the
		// cache does not own them).
		compactUnifiedState(s.stateStore, s.stateNS,
			feats.Cache.Entries.Limit.Disk, feats.Cache.Latency.Limit.Disk, feats.Cache.Delegation.Limit.Disk)
		cc.CleanupLatency()
		s.dnsResolver.CleanupDelegations()
	})
}

// runBackgroundTicker runs fn on each tick of a time.Ticker with the given
// interval. The ticker is automatically stopped on return. A panic in fn
// recovers INSIDE the tick loop (HandlePanic logs + samples) and the next
// tick still runs: the deferred recover sits on the loop, not the goroutine,
// so one panicking tick cannot permanently kill a periodic task (cookie
// rotation, state compaction, pool reaping, ODoH key rotation) — the task
// outlives the crash and returns via backgroundCtx cancellation.
func (s *Server) runBackgroundTicker(name string, interval time.Duration, fn func()) {
	s.backgroundGroup.Go(func() error {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				func() {
					defer zdnsutil.HandlePanic(name)
					fn()
				}()
			case <-s.backgroundCtx.Done():
				return nil
			}
		}
	})
}

// startODoHKeyRotation ticks the shared ODoH target-key rotator (RFC 9230
// §5 daily-rotation recommendation): a fresh keypair per period, retired
// keys stay decryptable for the overlap.  No-op when the ODoH service is
// absent or rotation is off.
func (s *Server) startODoHKeyRotation() {
	rotator, period := s.odoh.KeyRotation()
	if rotator == nil {
		return
	}
	s.runBackgroundTicker("ODoH key rotation", period, func() {
		fresh := rotator.Rotate(time.Now())
		log.Infof("TLS: ODoH target key rotated (key_id %x, %d retired key(s) decryptable)", fresh.KeyID(), rotator.RetiredCount())
	})
}

// startCookieRotation rotates the DNS cookie secret on a fixed interval.
func (s *Server) startCookieRotation() {
	ednsH := s.ednsHandler
	if ednsH == nil || ednsH.CookieGenerator == nil {
		return
	}
	s.runBackgroundTicker("DNS cookie secret rotation", config.DefaultCookieSecretRotationInterval, func() {
		if err := ednsH.CookieGenerator.RotateSecret(); err != nil {
			log.Warnf("EDNS: cookie secret rotation failed (RFC 7873, RFC 9018): %v", err)
			return
		}
		log.Debugf("EDNS: rotated DNS cookie secret")
	})
}

// refreshECSOnce attempts a single ECS refresh and logs the result.
func (s *Server) refreshECSOnce() {
	ednsH := s.ednsHandler
	if ednsH == nil {
		return
	}
	ecsList, changed, err := ednsH.RefreshDefaultECS()
	if err != nil {
		log.Warnf("EDNS: default ECS refresh failed (RFC 7871): %v", err)
		return
	}
	if !changed {
		return
	}
	for _, ecs := range ecsList {
		if ecs != nil {
			log.Debugf("EDNS: refreshed default ECS (RFC 7871): %s/%d", ecs.Address, ecs.SourcePrefix)
		}
	}
}

// startECSRefresh periodically refreshes the default EDNS Client Subnet value.
func (s *Server) startECSRefresh() {
	ednsH := s.ednsHandler
	if ednsH == nil || !ednsH.ShouldRefreshDefaultECS() {
		return
	}
	s.backgroundGroup.Go(func() error {
		defer zdnsutil.HandlePanic("EDNS default ECS refresh")
		// Skip the initial refresh if shutdown was already triggered — the
		// ECS lookup is a network round trip that must not run after close.
		select {
		case <-s.backgroundCtx.Done():
			return nil
		default:
		}
		s.refreshECSOnce()
		ticker := time.NewTicker(config.DefaultECSRefreshInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				s.refreshECSOnce()
			case <-s.backgroundCtx.Done():
				return nil
			}
		}
	})
}

// startPoolReap periodically drops dead sockets/connections from all
// outbound pools — an idle-recycled socket otherwise stays pinned under its
// address key (counting against the global cap) until that address is
// queried again.  The short interval keeps dead sockets from starving the
// pools' caps between queries.
func (s *Server) startPoolReap() {
	s.runBackgroundTicker("pool reap", config.DefaultPoolReapInterval, func() {
		if s.queryClient != nil {
			s.queryClient.ReapDeadConns()
		}
	})
}

// startPrefetchCooldownCleanup periodically evicts stale entries from the prefetch cooldown map.
func (s *Server) startPrefetchCooldownCleanup() {
	s.runBackgroundTicker("prefetch cooldown cleanup", config.DefaultPrefetchThrottleInterval*10, func() {
		s.prefetchCooldown.Cleanup(log.NowUnixNano(), config.DefaultPrefetchThrottleInterval.Nanoseconds())
	})
}

// startDNSSECUpstreamProbe warns about dnssec_enforce upstreams that strip
// DNSSEC records: such an upstream can never satisfy local validation, so
// every signed name fails closed with a DNSSEC EDE (10 at a zone apex, 12
// below it).  The probe is a single root-DNSKEY query per enforcing
// upstream, run once at startup — the warning names the configuration
// problem before the first client query.
func (s *Server) startDNSSECUpstreamProbe() {
	go func() {
		defer zdnsutil.HandlePanic("DNSSEC upstream probe")
		for _, addr := range s.dnsResolver.ProbeDNSSECUpstreams(s.ctx) {
			log.Warnf("SECURITY: upstream %s answered . DNSKEY without an RRSIG — it strips DNSSEC records; dnssec_enforce will fail closed for signed names (use a DNSSEC-preserving upstream, RFC 4035 §3.2.2)", addr)
		}
	}()
}

func (s *Server) setupSignalHandling() {
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		defer zdnsutil.HandlePanic("Signal handler")
		defer signal.Stop(sigChan)
		select {
		case sig := <-sigChan:
			log.Infof("SIGNAL: received signal %v, starting graceful shutdown", sig)
			s.shutdownServer()
		case <-s.ctx.Done():
		}
	}()
	// NOTE: This goroutine is not tracked in any errgroup or WaitGroup.
	// It exits cleanly when sigChan receives or s.ctx is cancelled.
	// If Wait() dependencies are added to shutdownServer, this goroutine
	// must be tracked to avoid a shutdown hang.
}

func (s *Server) shutdownServer() {
	s.handler.MarkClosed()

	log.Infof("SERVER: starting DNS server shutdown")

	// NOTE: This function does NOT wait for the protocol server errgroup (g)
	// created in Start(). That errgroup's goroutines (TLS, DNSCrypt, TLCP,
	// plain listeners) exit when their contexts are cancelled below. The
	// coordinator goroutine that calls g.Wait() is also orphaned — the
	// shutdown path uses cancel-only signalling instead of a coordinated
	// group wait.

	if s.cancel != nil {
		s.cancel(errors.New("server shutdown"))
	}

	// The Supervisor walks the listeners down in the explicit priority
	// table (shared before tls — the Mux close unblocks the QUIC wrapper
	// reads; running it after the TLS shutdown deadlocked the whole server
	// whenever DNSCrypt shared a UDP port with DoH3).
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), config.DefaultShutdownTimeout)
	defer shutdownCancel()
	// Cache is intentionally closed AFTER background tasks and cache-refresh
	// goroutines finish, so that inflight cache writes during shutdown are
	// completed rather than silently dropped (comment kept from the
	// pre-supervisor flow — the ordering note lives with the cache close).

	if s.supervisor != nil {
		if err := s.supervisor.Shutdown(shutdownCtx); err != nil {
			log.Errorf("SERVER: listener shutdown failed: %v", err)
		}
	}
	// Wait for background and cache-refresh goroutines BEFORE closing the
	// query client — inflight refresh/resolve goroutines need outbound
	// connections to complete.
	bgDone := make(chan error, 1)
	go func() {
		defer zdnsutil.HandlePanic("Background group wait")
		bgDone <- s.backgroundGroup.Wait()
	}()

	bgTimer := time.NewTimer(config.DefaultBackgroundShutdownTimeout)
	defer bgTimer.Stop()
	select {
	case err := <-bgDone:
		if err != nil {
			log.Warnf("SERVER: background goroutines failed: %v", err)
		}
		log.Infof("SERVER: all background tasks shut down")
	case <-bgTimer.C:
		log.Errorf("SERVER: background tasks shutdown timed out")
	}

	refreshDone := make(chan error, 1)
	go func() {
		defer zdnsutil.HandlePanic("Cache refresh group wait")
		refreshDone <- s.cacheRefreshGroup.Wait()
	}()

	refreshTimer := time.NewTimer(config.DefaultBackgroundShutdownTimeout)
	defer refreshTimer.Stop()
	select {
	case err := <-refreshDone:
		if err != nil {
			log.Warnf("SERVER: cache refresh group failed: %v", err)
		}
		log.Infof("SERVER: all cache refresh tasks shut down")
	case <-refreshTimer.C:
		log.Errorf("SERVER: cache refresh tasks shutdown timed out")
	}

	// Close latency prober before the query client — it owns HTTP/3
	// QUIC connections that must be released explicitly.
	if p := s.prober; p != nil {
		p.Close()
	}

	// Close pooled connections and transports now that all background
	// goroutines (including cache refresh) have finished.
	if s.queryClient != nil {
		s.queryClient.Close()
	}

	if cacheStore := s.cacheStore; cacheStore != nil {
		// Push the in-memory tiers to their spill stores before closing
		// (entries + latency; the delegation spill flushes in the resolver's
		// own shutdown hook).  Bounded by DefaultShutdownTimeout: a stalled
		// disk must not hang shutdown forever.  The unified state file's
		// shared store drains and closes here as the last step — every
		// module's flush has landed by then.
		saveDone := make(chan struct{})
		go func() {
			defer zdnsutil.HandlePanic("Shutdown state save")
			defer close(saveDone)
			cc, ok := cacheStore.(*cache.Cache)
			if !ok {
				return
			}
			cc.Flush()
			s.dnsResolver.FlushDelegationSpill()
			if s.stateStore != nil {
				s.closeUnifiedState()
			}
		}()
		select {
		case <-saveDone:
			// The goroutine finished (unified state closed last), so the
			// cache close cannot race a still-running flush.
			zdnsutil.CloseWithLog(cacheStore, "Cache store", "SERVER")
		case <-time.After(config.DefaultShutdownTimeout):
			// Skip the cache close: the abandoned goroutine may still be
			// inside Flush()/FlushDelegationSpill()/closeUnifiedState(), and
			// closing the cache (or the state store) under it is a
			// nondeterministic shutdown-path data race.  The process is
			// exiting — leak-on-exit is the intended end state of a shutdown
			// close sweep, so the goroutine owns the remaining teardown.
			log.Warnf("SERVER: state flush timed out — skipping the cache close, the flush goroutine owns the exit")
		}
	}

	if s.shutdown != nil {
		// Idempotent: the signal handler and the shutdown-timeout path can
		// both reach here — a second close would panic.
		s.shutdownOnce.Do(func() { close(s.shutdown) })
	}

	log.Infof("SERVER: shutdown complete")

	log.DefaultTimeCache.Stop()
}
