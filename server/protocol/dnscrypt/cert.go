// DNSCrypt certificate lifecycle: key-pair generation, rotation, renewal
// loop, persistence, and the certificate TXT records served for resolver
// discovery.

package dnscrypt

import (
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"
	"zjdns/config"
	"zjdns/dnscert"
	dnscryptcrypto "zjdns/internal/dnscryptcrypto"
	"zjdns/internal/log"
	"zjdns/internal/lrumap"

	zdnsutil "zjdns/internal/dnsutil"

	"github.com/cloudflare/circl/sign/ed25519"
)

// keyEntry holds a pair of classical and PQ certificates for one key window.
// Window expiry is judged by the cert's NotAfter (24h validity); keyEntry
// itself carries no timestamps.  Certificates are immutable once minted —
// handshake marshals them on demand.
type keyEntry struct {
	pair *dnscryptcrypto.CertPair

	// Precomputed handshake artifacts: the certificate is immutable once
	// minted; the TXT chunks and wire size are precomputed once.
	classicalTXT []string
	pqTXT        []string
	pqWireSize   int
}

// ticketKeyGen is one ticket-key generation (§11.7): the sealing key TK and
// the 4-byte identifier embedded in every ticket it seals (first 4 bytes of
// SHA-256(TK)).
type ticketKeyGen struct {
	key [dnscryptcrypto.XchachaKeySize]byte
	id  [dnscryptcrypto.TicketKeyIDSize]byte
}

// ticketKeyRing is the immutable ticket-key view published atomically (same
// snapshot discipline as keySnapshot): cur seals new tickets, prev (nil
// before the first rotation) still opens tickets presented after a rotation.
// The ring never holds more than current + previous, and prev is erased by
// the 30s purge sweep once the advertised ticket lifetime has passed since
// its retirement — §11.7 caps the overlap at that lifetime ("MUST NOT
// exceed the advertised ticket lifetime"), far below one renewal interval.
type ticketKeyRing struct {
	cur  ticketKeyGen
	prev *ticketKeyGen
	// prevSince is prev's retirement time (unix seconds, NowUnix32 clock).
	prevSince uint32
}

// newKeyEntry precomputes the pair's TXT chunks (classical and PQ) and the
// PQ wire size — they are served on every certificate fetch.
// ticketOverlapSkew is the grace added when pruning the superseded ticket
// key past its §11.7 lifetime cap.
const ticketOverlapSkew = 60

func newKeyEntry(pair *dnscryptcrypto.CertPair) keyEntry {
	return keyEntry{
		pair:         pair,
		classicalTXT: buildCertTXTForCert(pair.Classical),
		pqTXT:        buildCertTXTForCert(pair.PQ),
		pqWireSize:   certTXTWireSize(pair.PQ),
	}
}

// ResetKeys regenerates the DNSCrypt crypto state from fresh random keys:
// a single new cert window replaces all current windows and the state is
// persisted immediately (CHAOS zjdns.dnscrypt.clear).  The provider identity
// (signingSK) comes from config and is unchanged — the sdns:// stamp stays
// valid, but clients must fetch the new certificate to reconnect.
func (s *Server) ResetKeys() error {
	now := dnscryptcrypto.NowUnix32()
	// Serialized with updateKeys (renewal ticker) under s.mu — concurrent
	// minting from the same previous produces duplicate windows.
	s.mu.Lock()
	// Passing nil previous breaks the seed chain: the reset window starts
	// a new chain from a fresh random seed.
	entries := s.deriveAndSign(nil, now)
	if len(entries) == 0 {
		s.mu.Unlock()
		return errors.New("reset: fresh key pair generation failed")
	}

	// Clear old shared key cache before replacing to release cached keys.
	s.sharedKeyCache.Clear()
	s.sharedKeyCache = lrumap.New[[32]byte, [32]byte](config.DefaultDNSCryptSharedKeyCacheSize)
	// The PQ ticket key is NOT rotated here (ResetKeys only changes cert
	// windows); it turns over on the renewal ticker via rotateTicketKey.
	serial := entries[0].pair.Classical.Serial
	s.keys = entries
	s.publishKeys()
	s.mu.Unlock()

	if err := s.Save(); err != nil {
		return fmt.Errorf("persist reset state: %w", err)
	}
	log.Infof("DNSCRYPT: keys reset (serial=%d)", serial)
	return nil
}

// Save persists the current identity + windows to the unified state file's
// dnscrypt namespace.
// No-op when no store is configured.  Safe to call concurrently with queries.
func (s *Server) Save() error {
	if s.store == nil {
		return nil
	}
	identity := encodeIdentity(s.signingSK)
	if identity == nil {
		return errors.New("signing key is not Ed25519")
	}
	s.mu.RLock()
	windows := encodeWindows(stateWindows(s.keys))
	s.mu.RUnlock()
	return saveDNSCryptState(s.store, identity, windows)
}

// renewalLoop renews the resolver short-term keys on a fixed renewal
// interval (matching the reference encrypted-dns-server's 8h ticker) and
// purges expired windows on a short safety-net sweep.  Renewal timing is
// deliberately NOT anchored to window boundaries: updateKeys() runs at
// startup and walks the seed chain forward, so a missed boundary is always
// caught up on the next call.
func (s *Server) renewalLoop() {
	defer zdnsutil.HandlePanic("DNSCRYPT key rotation")
	renewal := time.NewTicker(s.renewal)
	defer renewal.Stop()
	purge := time.NewTicker(config.DefaultDNSCryptKeyPurgeInterval)
	defer purge.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-renewal.C:
			s.updateKeys()
			// §11.7: rotate the ticket key on the cert-renewal cadence —
			// the ticket-key lifetime must not be shorter than the ticket
			// lifetime, and one renewal (8h) covers every presentable
			// ticket (600s) many times over.
			s.rotateTicketKey()
		case <-purge.C:
			s.purgeExpiredKeys()
		case <-s.rotateCh:
			return
		}
	}
}

// newTicketKeyGen mints a fresh ticket-key generation: a crypto-random TK
// with its ID derived as the first 4 bytes of SHA-256(TK) (§11.7).
func newTicketKeyGen() (ticketKeyGen, error) {
	var g ticketKeyGen
	if _, err := rand.Read(g.key[:]); err != nil {
		return g, fmt.Errorf("generating ticket key: %w", err)
	}
	id := sha256.Sum256(g.key[:])
	copy(g.id[:], id[:dnscryptcrypto.TicketKeyIDSize])
	return g, nil
}

// rotateTicketKey advances the ticket-key ring (§11.7: "ticket keys MUST be
// erased promptly at rotation"): the outgoing current generation is kept
// openable as previous, and the superseded previous generation is erased —
// dropped from the ring entirely, so no future ticket can be opened with it
// (in-flight readers finish against their own loaded snapshot; the dropped
// memory becomes collectable).
func (s *Server) rotateTicketKey() {
	g, err := newTicketKeyGen()
	if err != nil {
		log.Warnf("DNSCRYPT: ticket key rotation failed (keeping current): %v", err)
		return
	}
	// prevSince is THIS rotation's time — prev is the generation retiring
	// here, never the previous rotation's (carrying that forward would let
	// the purge sweep erase the fresh prev while its last-600s tickets are
	// still live).
	next := &ticketKeyRing{cur: g, prevSince: dnscryptcrypto.NowUnix32()}
	if old := s.ticketKeys.Load(); old != nil {
		p := old.cur // value copy — the old ring is dropped whole
		next.prev = &p
	}
	s.ticketKeys.Store(next)
	if log.IsDebug() {
		log.Debugf("DNSCRYPT: ticket key rotated (previous generation remains openable)")
	}
}

// purgeExpiredKeys removes key windows whose NotAfter has passed, always
// keeping the newest entry so the key list is never empty.  The
// authoritative purge happens inside updateKeys(); this short-interval sweep
// only makes removal prompt between renewals.
func (s *Server) purgeExpiredKeys() {
	now := dnscryptcrypto.NowUnix32()
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, k := range s.keys {
		if n > 0 && k.pair.Classical.NotAfter < now {
			continue
		}
		s.keys[n] = k
		n++
	}
	removed := len(s.keys) - n
	if removed > 0 {
		s.keys = s.keys[:n]
		s.publishKeys()
		log.Debugf("DNSCRYPT: purged %d expired key window(s), active=%d", removed, n)
	}
	// §11.7: the ticket-key overlap MUST NOT exceed the advertised ticket
	// lifetime — drop the previous generation once no live ticket can name
	// it (every ticket it sealed expires within the lifetime of its
	// issuance, which precedes the retirement).  The skew covers clock
	// reading jitter between sealer and purger.
	if ring := s.ticketKeys.Load(); ring != nil && ring.prev != nil &&
		now >= ring.prevSince && // a wall-clock step-back must not underflow into an instant erase
		now-ring.prevSince > uint32(config.DefaultDNSCryptPQTicketLifetime/time.Second)+ticketOverlapSkew {
		s.ticketKeys.Store(&ticketKeyRing{cur: ring.cur})
		log.Debugf("DNSCRYPT: superseded ticket key erased past its overlap (§11.7)")
	}
}

// current returns the newest key pair (the one used for encrypting responses).
// Returns nil when no window is active — updateKeys() briefly holds no keys
// between purging expired windows and minting replacements.
func (s *Server) current() *dnscryptcrypto.CertPair {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.keys) == 0 {
		return nil
	}
	return s.keys[0].pair
}

// updateKeys renews the certificate windows, mirroring the reference
// encrypted-dns-server update(): windows past NotAfter are purged, then the
// seed chain is walked forward from the newest surviving window to mint every
// window whose start falls within now+renewal.  Called on the renewal ticker
// and once at startup to catch up on renewals missed while stopped.
func (s *Server) updateKeys() {
	now := dnscryptcrypto.NowUnix32()

	// Window minting is serialized under s.mu: ResetKeys (CHAOS handler)
	// and the renewal ticker can otherwise run concurrently, both deriving
	// from the same previous and minting duplicate windows for the same
	// tsStart.  deriveAndSign is ~ms-scale (signing) and runs at
	// startup/ticker frequency — blocking decrypts briefly is acceptable.
	s.mu.Lock()

	// Purge windows past NotAfter (no overlap grace).
	n := 0
	for _, k := range s.keys {
		if k.pair.Classical.NotAfter >= now {
			s.keys[n] = k
			n++
		}
	}
	s.keys = s.keys[:n]
	var previous *dnscryptcrypto.CertPair
	if len(s.keys) > 0 {
		previous = s.keys[0].pair // newest-first order
	}

	newEntries := s.deriveAndSign(previous, now)
	if len(newEntries) == 0 && len(s.keys) == 0 {
		// Nothing usable at all (e.g. chain generation failed): mint an
		// emergency window from a fresh random seed.
		newEntries = s.deriveAndSign(nil, now)
	}
	if len(newEntries) > 0 {
		s.keys = append(newEntries, s.keys...)
		// Clear old shared key cache before replacing to release cached keys.
		s.sharedKeyCache.Clear()
		s.sharedKeyCache = lrumap.New[[32]byte, [32]byte](config.DefaultDNSCryptSharedKeyCacheSize)
		// The PQ ticket key is rotated by renewalLoop alongside this call —
		// not here: updateKeys also runs at startup, where rotating would
		// needlessly demote the fresh generation to previous.
	}
	active := len(s.keys)
	s.publishKeys()
	s.mu.Unlock()

	// Persist the new window set outside the lock: Save() takes RLock
	// itself, and holding the write lock would deadlock.
	if err := s.Save(); err != nil {
		log.Warnf("DNSCRYPT: rotated state persistence failed: %v", err)
	}

	log.Debugf("DNSCRYPT: renewed certificates (active=%d)", active)
}

// deriveAndSign walks the seed chain forward from previous and returns every
// window whose start falls within [now, now+renewal], newest first.  Each
// window's X25519 resolver key is derived from the previous window's secret
// key (ratchet: seed_0 → kp_0 → sk_0-as-seed_1 → kp_1 → …), matching the
// reference encrypted-dns-server.  A nil previous mints a single window from
// a fresh random seed — the start of a new chain.
func (s *Server) deriveAndSign(previous *dnscryptcrypto.CertPair, now uint32) []keyEntry {
	signingPK, ok := s.signingSK.Public().(ed25519.PublicKey)
	if !ok {
		return nil
	}
	rc := dnscert.ResolverConfig{
		ProviderName: s.providerName,
		PublicKey:    dnscryptcrypto.HexEncodeKey(signingPK),
		PrivateKey:   dnscryptcrypto.HexEncodeKey(s.signingSK),
	}

	renewalSec := uint32(s.renewal / time.Second) //nolint:gosec // G115: validated ≥ 1m, far below uint32 seconds
	ttlSec := uint32(config.DefaultDNSCryptCertificateTTL / time.Second)

	var (
		tsStart uint32
		seed    [32]byte
	)
	if previous == nil {
		sk, _, err := dnscryptcrypto.GenerateRandomKeyPair()
		if err != nil {
			log.Warnf("DNSCRYPT: fresh resolver key generation failed: %v", err)
			return nil
		}
		seed = sk
		tsStart = now
	} else {
		seed = previous.Classical.ResolverSk
		tsStart = previous.Classical.NotBefore + renewalSec
	}

	var entries []keyEntry // newest first
	for tsStart <= now+renewalSec {
		sk, pk := dnscryptcrypto.X25519KeyPairFromSeed(seed)
		seed = sk // chain: this window's SK seeds the next

		// Long-downtime catch-up: skip signing windows whose start fell
		// more than DefaultDNSCryptMintCatchup renewals ago — their
		// certificates are long expired and no client can hold a live one.
		// The seed ratchet still advances through every step, so the next
		// minted window derives from the same chain the reference server's
		// seed walk produces.
		if tsStart+renewalSec*config.DefaultDNSCryptMintCatchup < now {
			tsStart += renewalSec
			continue
		}

		if now >= tsStart {
			rc.ResolverSk = dnscryptcrypto.HexEncodeKey(sk[:])
			rc.ResolverPk = dnscryptcrypto.HexEncodeKey(pk[:])
			pair, err := rc.NewCertPair(tsStart, tsStart+ttlSec)
			if err != nil {
				log.Warnf("DNSCRYPT: cert pair generation failed (ts_start=%d): %v", tsStart, err)
				tsStart += renewalSec
				continue
			}
			entries = append([]keyEntry{newKeyEntry(pair)}, entries...)
		}
		tsStart += renewalSec
	}
	return entries
}

func buildCertTXTForCert(cert *dnscryptcrypto.Certificate) []string {
	certBytes, err := cert.MarshalBinary()
	if err != nil {
		log.Warnf("DNSCRYPT: marshal cert failed: %v", err)
		return nil
	}
	escaped := escapeBackslash(certBytes)
	return chunkEscapedTXT(escaped)
}

// chunkEscapedTXT splits escaped cert bytes into RFC 1035 §3.3
// character-strings (≤255 bytes each), never splitting a doubled backslash
// across a boundary: every '\' in the escaped form is the first half of a
// "\\" pair, and the consuming parser folds the pair on the JOINED string —
// a chunk ending in a lone '\' would escape-decode as the wrong byte.
func chunkEscapedTXT(escaped []byte) []string {
	const maxChunk = 255
	var chunks []string
	for i := 0; i < len(escaped); {
		end := min(i+maxChunk, len(escaped))
		// Retreat one byte only when the run of backslashes ending at
		// end-1 is ODD (end-1 is a pair's first half).  A 4-run with the
		// boundary between its halves has an even run at end-1 — the
		// chunk already ends on a complete pair, and the old
		// escaped[end-1]=='\\' && escaped[end]=='\\' test would retreat
		// into the run, leaving an orphan first-half '' at the tail.
		if end < len(escaped) && escaped[end-1] == '\\' {
			run := 0
			for j := end - 1; j >= i && escaped[j] == '\\'; j-- {
				run++
			}
			if run%2 == 1 {
				end--
			}
		}
		chunks = append(chunks, string(escaped[i:end]))
		i = end
	}
	return chunks
}

func certTXTWireSize(cert *dnscryptcrypto.Certificate) int {
	certBytes, err := cert.MarshalBinary()
	if err != nil {
		return 0
	}
	escaped := escapeBackslash(certBytes)
	// A chunk can lose one byte to the pair-boundary retreat, so the
	// block count is bounded by 254-byte chunks — overestimating by one
	// block is safe (a cert that might have fit is skipped), underestimating
	// puts one byte past the wire budget and breaks the reply (§11.3).
	nChunks := (len(escaped) + 253) / 254
	// RR header (pointer compressed name): type(2) + class(2) + ttl(4) + rdlength(2)
	// Rdata: 1-byte length prefix per chunk + chunk data
	rdataLen := nChunks + len(escaped)
	return 12 + rdataLen
}

func escapeBackslash(b []byte) []byte {
	n := 0
	for _, c := range b {
		if c == '\\' {
			n++
		}
	}
	if n == 0 {
		return b
	}
	out := make([]byte, 0, len(b)+n)
	for _, c := range b {
		if c == '\\' {
			out = append(out, '\\', '\\')
		} else {
			out = append(out, c)
		}
	}
	return out
}
