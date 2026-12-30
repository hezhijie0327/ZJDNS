package dnscrypt

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"zjdns/config"
	dnscryptcrypto "zjdns/internal/dnscryptcrypto"
	"zjdns/internal/log"
	zstamp "zjdns/internal/stamp"
	"zjdns/server/transport"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// certPair holds the best PQ and classical certificates from a server.
type certPair struct {
	pq        *dnscryptcrypto.Certificate
	classical *dnscryptcrypto.Certificate
}

// State caches per-upstream DNSCrypt resolver state.
type State struct {
	mu sync.Mutex

	serverAddress string
	sharedKey     [dnscryptcrypto.SharedKeySize]byte
	secretKey     [dnscryptcrypto.KeySize]byte
	publicKey     [dnscryptcrypto.KeySize]byte
	serverPK      []byte
	clientMagic   [dnscryptcrypto.ClientMagicSize]byte
	esVersion     dnscryptcrypto.CryptoConstruction
	expires       time.Time

	// minQueryLen is the padded UDP query budget.  Grows on TC (blindAdjust),
	// shrinks when responses stay well below it (adjustQuerySize) — the
	// "MAY increase or decrease this value over time" of draft §5.4.2.  Atomic:
	// the estimator runs lock-free on the per-response hot path while the rest
	// of State stays behind mu.
	minQueryLen atomic.Int32
	// ewmaQuerySize holds the EWMA of encrypted response wire sizes as
	// float64 bits (sync/atomic has no float type).
	ewmaQuerySize atomic.Uint64
	ephemeralKeys bool                         // time-window X25519 keys for forward secrecy (default true)
	resolverPK    [dnscryptcrypto.KeySize]byte // resolver X25519 public key

	// Ephemeral-key window (rotated under mu, see prepareQuery): one
	// X25519 key pair + derived shared key per DefaultDNSCryptEphemeralKeyWindow
	// instead of per query.
	ephemeralSK     [dnscryptcrypto.KeySize]byte
	ephemeralPK     [dnscryptcrypto.KeySize]byte
	ephemeralShared [dnscryptcrypto.SharedKeySize]byte
	ephemeralEnd    time.Time

	// PQ fields — only set when the server offers a PQ certificate.
	pqPublicKey       []byte
	pqCertContext     []byte
	pqTicket          []byte
	pqResumeSecret    [dnscryptcrypto.SharedKeySize]byte
	pqTicketExpiry    time.Time
	pqCiphertext      []byte
	pqEncapsulatedKey [dnscryptcrypto.SharedKeySize]byte

	// Network fingerprint for resumption tickets (draft-denis-dprive-
	// dnscrypt §11.7.3): a ticket is a linkable handle bound to the
	// network it was obtained on, so a moved host must discard it.
	// netAddrsSnap is the last-seen interface-address snapshot,
	// netCheckedAt the log.NowUnix() of that check (throttled to
	// DefaultDNSCryptNetChangeCheckInterval — never per query).
	// listAddrs is injectable for tests.
	netAddrsSnap string
	netCheckedAt int64
	listAddrs    func() ([]net.Addr, error)
}

// ewmaDecay is the SimpleEWMA decay factor of the response-size estimator.
// Mirrors dnscrypt-proxy's VividCortex/ewma DECAY = 2/(age+1) with the
// default 30-sample window (estimators.go).
const ewmaDecay = 2.0 / 31.0

// errCacheClosed is returned by cachedState when the certificate cache is
// gone — the Client is shutting down.
var errCacheClosed = errors.New("dnscrypt client shutting down")

// adjustQuerySize feeds the observed encrypted response wire size into the
// EWMA and shrinks minQueryLen when responses stay well below the padded
// query budget — the "decrease over time" branch of draft §5.4.2
// (dnscrypt-proxy QuestionSizeEstimator.adjust).  Shrink only fires once the
// average is below half the current budget (hysteresis) and never below the
// initial 512-byte floor.  Lock-free: a CAS loop updates the EWMA on the
// per-response hot path (responses arrive on the read path, which otherwise
// never touches state.mu).  The non-CAS minQueryLen Store may race a
// concurrent blindAdjust escalation computed against the pre-reset EWMA —
// self-healing (the next TC re-escalates), one lost padding escalation in a
// rare interleaving.
func (s *State) adjustQuerySize(wireLen int) {
	for {
		old := math.Float64frombits(s.ewmaQuerySize.Load())
		next := old*(1-ewmaDecay) + float64(wireLen)*ewmaDecay
		if !s.ewmaQuerySize.CompareAndSwap(math.Float64bits(old), math.Float64bits(next)) {
			continue
		}
		if budget := s.minQueryLen.Load(); next > float64(config.DefaultDNSCryptMinQueryLen) && next < float64(budget)/2 {
			s.minQueryLen.Store(max(config.DefaultDNSCryptMinQueryLen, budget/2))
		}
		return
	}
}

// blindAdjust doubles minQueryLen on a truncated response and resets the EWMA
// to the new value, so a shrink cannot immediately undo the growth — the
// "increase" branch of draft §5.4.2 (dnscrypt-proxy QuestionSizeEstimator
// blindAdjust).  Returns false when already at the transport cap; the caller
// then falls back to TCP (draft §5.4.2 item 1).
func (s *State) blindAdjust() bool {
	for {
		cur := s.minQueryLen.Load()
		next := min(max(cur*2, cur+64), int32(dnscryptcrypto.MaxDNSUDPPacketSize))
		if next == cur {
			return false
		}
		if s.minQueryLen.CompareAndSwap(cur, next) {
			s.ewmaQuerySize.Store(math.Float64bits(float64(next)))
			return true
		}
	}
}

// checkNetworkMoved discards the PQ resumption ticket and resume secret when
// the host's interface address set changed since the last check — the ticket
// is a stable, linkable identifier (draft-denis-dprive-dnscrypt §11.7.3: "a
// client SHOULD therefore treat a ticket as bound to the network on which it
// was obtained ... discard the stored ticket and resume-secret").  The
// snapshot is recomputed at most every DefaultDNSCryptNetChangeCheckInterval
// (never per query); the first call only records the baseline.  Called with
// state.mu held, before prepareQuery decides between a resumed and a fresh
// query — a wiped ticket falls through to fresh X-Wing encapsulation.
func (s *State) checkNetworkMoved(now int64) {
	if s.listAddrs == nil {
		return
	}
	if now-s.netCheckedAt < int64(config.DefaultDNSCryptNetChangeCheckInterval/time.Second) {
		return
	}
	s.netCheckedAt = now
	addrs, err := s.listAddrs()
	if err != nil {
		return // keep the ticket when the address set cannot be read
	}
	snaps := make([]string, len(addrs))
	for i, a := range addrs {
		snaps[i] = a.String()
	}
	slices.Sort(snaps)
	snap := strings.Join(snaps, ",")
	if s.netAddrsSnap != "" && snap != s.netAddrsSnap {
		s.pqTicket = nil
		s.pqResumeSecret = [dnscryptcrypto.SharedKeySize]byte{}
		if log.IsDebug() {
			log.Debugf("UPSTREAM: DNSCrypt PQ resumption ticket discarded after network change")
		}
	}
	s.netAddrsSnap = snap
}

// resolveStamp extracts the server address, provider name, and public key from
// the upstream server configuration.
func (c *Client) resolveStamp(server *config.UpstreamServer) (addr, providerName string, publicKey []byte, err error) {
	if strings.HasPrefix(server.Address, "sdns://") {
		s, parseErr := zstamp.Parse(server.Address)
		if parseErr != nil {
			return "", "", nil, fmt.Errorf("parsing stamp: %w", parseErr)
		}
		if s.Proto != zstamp.ProtoDNSCrypt {
			return "", "", nil, fmt.Errorf("stamp is not DNSCrypt (proto=%d)", s.Proto)
		}
		return s.Address, s.ProviderName, s.PublicKey, nil
	}

	addr = server.Address
	providerName = server.ServerName
	// Shape checks before the hex decode: a missing address or provider
	// name fails fast without paying for it.
	if addr == "" {
		return "", "", nil, errors.New("address is empty")
	}
	if providerName == "" {
		return "", "", nil, errors.New("provider_name is required for non-stamp DNSCrypt servers")
	}
	if server.PublicKey != "" {
		var pkErr error
		publicKey, pkErr = dnscryptcrypto.HexDecodeKey(server.PublicKey)
		if pkErr != nil {
			return "", "", nil, fmt.Errorf("decoding public key: %w", pkErr)
		}
	}
	if len(publicKey) == 0 {
		return "", "", nil, errors.New("public_key is required for non-stamp DNSCrypt servers")
	}

	return addr, providerName, publicKey, nil
}

// cachedState returns the cached State for cacheKey when it is fresh AND was
// built under the caller's current provider pin (publicKey).  A pin mismatch
// (the operator switched the configured pin, e.g. rotating after a suspected
// compromise) must not keep serving the old identity: the stale entry is
// deleted — so the singleflight second lookup cannot re-serve it either —
// and ok=false is reported so the fetch re-verifies certificates against
// the NEW pin (CWE-298).  err is non-nil only when the client is shutting
// down.
// dnscryptStateCacheKey builds the certificate-State cache key: the address
// and provider name plus the certificate posture — two upstreams sharing
// the address must not share a State whose es-version selection or forward
// secrecy belongs to the other's posture.
func dnscryptStateCacheKey(addr, providerName string, preferPQ, ephemeralKeys bool) string {
	return addr + "|" + providerName + "|pq=" + strconv.FormatBool(preferPQ) + "|ek=" + strconv.FormatBool(ephemeralKeys)
}

func (c *Client) cachedState(cacheKey string, publicKey []byte) (state *State, ok bool, err error) {
	c.cacheMu.Lock()
	defer c.cacheMu.Unlock()
	if c.cache == nil {
		return nil, false, errCacheClosed
	}
	state, ok = c.cache.Get(cacheKey)
	if ok && !bytes.Equal(state.serverPK, publicKey) {
		c.cache.Delete(cacheKey)
		ok = false
		if log.IsDebug() {
			log.Debugf("UPSTREAM: DNSCrypt cached certificate pin mismatch for %s — refetching against the new pin", cacheKey)
		}
	}
	if ok {
		ok = time.Now().Before(state.expires)
	}
	if !ok {
		state = nil
	}
	return state, ok, nil
}

// state fetches and caches the DNSCrypt certificate and shared key for the
// given resolver.
func (c *Client) state(
	ctx context.Context,
	addr string,
	providerName string,
	publicKey []byte,
	server *config.UpstreamServer,
	preferTCP bool,
	route *anonRoute,
) (*State, error) {
	providerName = dnsutil.Fqdn(providerName)

	// The certificate posture is part of the entry's identity (draft-denis-
	// dprive-dnscrypt §11.9 / forward secrecy): two upstreams sharing the
	// address and provider name but differing in pq_dnscrypt or
	// ephemeral_keys must not share a cached State — the strict-PQ upstream
	// would silently receive the classical-certificate entry, and the
	// ephemeral-keys setting would ride whichever entry came first.
	preferPQ := false
	if server.PQDNSCrypt != nil {
		preferPQ = *server.PQDNSCrypt
	}
	ephemeralKeys := true
	if server.EphemeralKeys != nil {
		ephemeralKeys = *server.EphemeralKeys
	}
	cacheKey := dnscryptStateCacheKey(addr, providerName, preferPQ, ephemeralKeys)

	state, ok, err := c.cachedState(cacheKey, publicKey)
	if err != nil {
		return nil, err
	}
	if ok {
		if log.IsDebug() {
			log.Debugf("UPSTREAM: DNSCrypt cert cache hit for %s", cacheKey)
		}
		return state, nil
	}
	if log.IsDebug() {
		log.Debugf("UPSTREAM: DNSCrypt cert cache miss for %s", cacheKey)
	}

	// Singleflight: a burst of new queries must not each fetch the
	// certificate independently (2 RTTs each — UDP then TCP).  One in-flight
	// fetch serves the whole batch; failures are not cached, so the next
	// query retries naturally.
	state, err, _ = c.stateGroup.Do(ctx, cacheKey, func(workCtx context.Context) (*State, error) {
		// Another goroutine may have populated the cache while we queued.
		// cachedState re-checks the pin (CWE-298): a queued follower whose
		// caller carries a NEWER pin never accepts the pre-switch entry.
		state, hit, lookupErr := c.cachedState(cacheKey, publicKey)
		if lookupErr != nil {
			return nil, lookupErr
		}
		if hit {
			return state, nil
		}
		// Hard budget for the fetch itself: a promoted follower's workCtx is
		// context.WithoutCancel(ctx) — no cancellation, no deadline — and
		// fetchCertOverUDP/TCP apply their own socket deadline (cert.go),
		// so both leader and promoted runs are always bounded.  Without this
		// wrapper a blackholed upstream leaks one goroutine per promoted
		// follower (each waits on conn.Read forever).
		fetchCtx, fetchCancel := context.WithTimeout(workCtx, certFetchTimeout)
		defer fetchCancel()
		return c.fetchState(fetchCtx, addr, providerName, publicKey, server, preferTCP, route, preferPQ, ephemeralKeys)
	})
	if err != nil {
		return nil, err
	}
	// The Do result is the LEADER's — a follower whose caller carries a
	// different pin (a stamp-rotation window sharing addr, provider name
	// and posture) must not accept it unvalidated: the closure's own
	// re-check ran with the leader's captured publicKey only.  Compare the
	// pins and fail this query if they differ; the next one refetches
	// against the new pin (CWE-298).
	if state != nil && !bytes.Equal(state.serverPK, publicKey) {
		return nil, fmt.Errorf("dnscrypt state pin mismatch after singleflight for %s", providerName)
	}
	return state, nil
}

// fetchState performs the certificate fetch and state construction for one
// resolver.  Called from state() under a singleflight — never concurrently
// for the same cacheKey.
func (c *Client) fetchState(
	ctx context.Context,
	addr, providerName string,
	publicKey []byte,
	server *config.UpstreamServer,
	preferTCP bool,
	route *anonRoute,
	preferPQ, ephemeralKeys bool,
) (*State, error) {
	certQuery := &dns.Msg{}
	certQuery.RecursionDesired = true
	// Random ID: the pooled UDP cert fetch routes responses by the echoed
	// message ID (2-byte key in the pool), so a fixed zero ID would make
	// sequential fetches indistinguishable from stale responses.
	certQuery.ID = uint16(rand.Uint32()) //nolint:gosec // G404: DNS message ID — not cryptographic
	txtRR := new(dns.TXT)
	txtRR.Hdr = dns.Header{Name: providerName, Class: dns.ClassINET}
	certQuery.Question = []dns.RR{txtRR}
	err := certQuery.Pack()
	if err != nil {
		return nil, fmt.Errorf("packing cert query: %w", err)
	}

	// §11.3: a client retrieving PQ certificates over UDP MUST pad the cert
	// query to cover the rollover certificate set, exactly as a query that
	// carries a ciphertext is already large enough to cover its response —
	// otherwise the target withholds the PQ records and the client silently
	// drops to classical for the duration of every rollover window.  Relayed
	// queries subtract the anonymized prefix: the budget bounds the whole
	// datagram at the relay's upstream hop (§10.3 item 2).
	paddedLen := config.DefaultDNSCryptRelayCertProbePaddedLen
	if route != nil {
		paddedLen -= dnscryptcrypto.AnonymizedOverhead
	}
	padCertQuery(certQuery, paddedLen)
	resp, err := c.fetchCert(ctx, addr, certQuery.Data, preferTCP, server, route)
	if err != nil {
		return nil, fmt.Errorf("fetching dnscrypt cert from %s: %w", addr, err)
	}

	if resp.Rcode != dns.RcodeSuccess {
		return nil, fmt.Errorf("fetching dnscrypt cert: server returned %s", dns.RcodeToString[resp.Rcode])
	}
	// RFC 7766 §7 discipline for the plain-DNS cert fetch: the pooled cert
	// exchange routes responses by 2-byte ID only, so a response answering
	// a different question must never reach parseCert — the client identity
	// would ride the certificate's whole validity window.
	if !transport.MatchQuestion(resp, certQuery) {
		return nil, fmt.Errorf("dnscrypt cert response question mismatch from %s (RFC 7766 §7)", addr)
	}

	cert, err := parseCert(resp.Answer, publicKey, providerName)
	if err != nil {
		return nil, fmt.Errorf("parsing dnscrypt cert: %w", err)
	}

	// The posture flags were read at the cache-key construction (the
	// entry's identity) — buildState re-derives the es-version selection
	// from them.  buildState sets it BEFORE the cache publish — the old
	// post-return write raced cache-hit readers and left a window where a
	// query saw the zero value (false) and fell back to the long-term key.
	state, err := c.buildState(addr, providerName, publicKey, cert, preferPQ, ephemeralKeys)
	if err != nil {
		return nil, err
	}
	return state, nil
}

// buildState constructs a State from parsed certificates.  With preferPQ
// (provisioned PQ knowledge, draft-denis-dprive-dnscrypt §11.9) the response
// MUST contain a usable PQ certificate — a classical-only response is an
// error, never a fallback; without provisioning the classical cert is used.
func (c *Client) buildState(
	addr, providerName string,
	publicKey []byte,
	cert *certPair,
	preferPQ bool,
	ephemeralKeys bool,
) (*State, error) {
	var esVersion dnscryptcrypto.CryptoConstruction
	var selectedCert *dnscryptcrypto.Certificate
	switch {
	case preferPQ:
		if cert.pq == nil {
			return nil, fmt.Errorf("no PQ dnscrypt certificate for %q (draft-denis-dprive-dnscrypt §11.9: provisioned PQ resolvers must not fall back to classical)", providerName)
		}
		esVersion = dnscryptcrypto.XWingPQ
		selectedCert = cert.pq
		if log.IsDebug() {
			log.Debugf("UPSTREAM: DNSCrypt PQ selected for %s (serial=%d)", addr, selectedCert.Serial)
		}
	case cert.classical != nil:
		esVersion = dnscryptcrypto.XChacha20Poly1305
		selectedCert = cert.classical
		if log.IsDebug() {
			log.Debugf("UPSTREAM: DNSCrypt classical selected for %s (serial=%d)", addr, selectedCert.Serial)
		}
	default:
		return nil, fmt.Errorf("no valid dnscrypt certificate for %q", providerName)
	}

	// A certificate already past NotAfter at selection time (race between
	// parseCert's IsDateValid snapshot and here) must fail the fetch, not
	// seed the cache — checked before the keypair work it would waste.
	if dnscryptcrypto.NowUnix32() > selectedCert.NotAfter {
		return nil, fmt.Errorf("selected dnscrypt certificate for %q expired (not_after=%d)", providerName, selectedCert.NotAfter)
	}

	var sharedKey [dnscryptcrypto.SharedKeySize]byte
	var secretKey, clientPK [dnscryptcrypto.KeySize]byte
	var err error
	if cert.classical != nil {
		secretKey, clientPK, err = dnscryptcrypto.GenerateRandomKeyPair()
		if err != nil {
			return nil, fmt.Errorf("generating key pair: %w", err)
		}
		sharedKey, err = dnscryptcrypto.ComputeSharedKey(
			dnscryptcrypto.XChacha20Poly1305, &secretKey, &cert.classical.ResolverPk,
		)
		if err != nil {
			return nil, fmt.Errorf("computing shared key: %w", err)
		}
	}
	// Cap the cache lifetime by the selected certificate's window: the policy
	// TTL alone let a state fetched just before expiry serve past NotAfter
	// with a stale client magic and shared key.  NotAfter is inclusive
	// (IsDateValid serves while now ≤ NotAfter), so the entry dies one
	// second past it.
	expires := time.Now().Add(config.DefaultDNSCryptCertificateCacheTTL)
	if certEnd := time.Unix(int64(selectedCert.NotAfter)+1, 0); certEnd.Before(expires) {
		expires = certEnd
	}

	state := &State{
		serverAddress: addr,
		sharedKey:     sharedKey,
		secretKey:     secretKey,
		publicKey:     clientPK,
		serverPK:      publicKey,
		clientMagic:   selectedCert.ClientMagic,
		esVersion:     esVersion,
		expires:       expires,
		listAddrs:     net.InterfaceAddrs,
		// Set before the cache publish below: the state any cache-hit
		// reader sees is fully configured (the old post-return write raced
		// readers and served the zero value in the publish window).
		ephemeralKeys: ephemeralKeys,
	}
	state.minQueryLen.Store(int32(config.DefaultDNSCryptMinQueryLen))
	state.ewmaQuerySize.Store(math.Float64bits(float64(config.DefaultDNSCryptMinQueryLen)))

	if cert.classical != nil {
		state.resolverPK = cert.classical.ResolverPk
	}
	if esVersion.IsPQ() && len(cert.pq.PqPublicKey) > 0 {
		state.pqPublicKey = cert.pq.PqPublicKey
		state.pqCertContext = cert.pq.PqCertContext
	}

	cacheKey := dnscryptStateCacheKey(addr, providerName, preferPQ, ephemeralKeys)
	c.cacheMu.Lock()
	if c.cache == nil {
		c.cacheMu.Unlock()
		return nil, errors.New("dnscrypt client closed")
	}
	c.cache.Set(cacheKey, state)
	c.cacheMu.Unlock()

	return state, nil
}

// deleteState removes a cached state entry so the next query re-fetches the
// certificate.  Called when a query fails — the server may have rotated its
// certificate, making the cached shared key and client magic invalid.
func (c *Client) deleteState(addr, providerName string) {
	providerName = dnsutil.Fqdn(providerName)
	c.cacheMu.Lock()
	if c.cache != nil {
		// Every posture variant of this address must go — the caller
		// invalidates on a query failure (a rotated certificate), and the
		// next query may build its key under any posture combination.
		for _, pq := range []bool{false, true} {
			for _, ek := range []bool{false, true} {
				c.cache.Delete(dnscryptStateCacheKey(addr, providerName, pq, ek))
			}
		}
	}
	c.cacheMu.Unlock()
	if log.IsDebug() {
		log.Debugf("UPSTREAM: DNSCrypt cert cache invalidated for %s|%s (all postures)", addr, providerName)
	}
}

// parseCert parses and verifies DNSCrypt certificates from DNS TXT answer
// records, returning the best PQ and classical certs separately.
func parseCert(
	answer []dns.RR,
	serverPK []byte,
	providerName string,
) (*certPair, error) {
	var bestPQ, bestClassical *dnscryptcrypto.Certificate
	var bestPQSerial, bestClSerial uint32
	for _, rr := range answer {
		txt, ok := rr.(*dns.TXT)
		if !ok {
			continue
		}
		certStr := strings.Join(txt.Txt, "")
		cert := &dnscryptcrypto.Certificate{}
		if unmarshalErr := cert.UnmarshalBinary(dnscryptcrypto.UnpackTxtString(certStr)); unmarshalErr != nil {
			continue
		}
		if !cert.IsDateValid() {
			continue
		}
		if !cert.VerifySignature(serverPK) {
			continue
		}
		if cert.ESVersion.IsPQ() {
			if bestPQ == nil || cert.Serial > bestPQSerial {
				bestPQ = cert
				bestPQSerial = cert.Serial
			}
		} else {
			if bestClassical == nil || cert.Serial > bestClSerial {
				bestClassical = cert
				bestClSerial = cert.Serial
			}
		}
	}
	if bestPQ == nil && bestClassical == nil {
		return nil, fmt.Errorf("no valid dnscrypt certificate for %q", providerName)
	}
	return &certPair{pq: bestPQ, classical: bestClassical}, nil
}
