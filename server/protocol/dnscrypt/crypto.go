package dnscrypt

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"sync/atomic"
	"time"
	"zjdns/config"
	dnscryptcrypto "zjdns/internal/dnscryptcrypto"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/log"
	"zjdns/internal/lrumap"
	"zjdns/internal/pool"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// replayKey is the fixed-size replay-cache key: client magic, client
// nonce half, client key prefix.  An array key removes the per-query
// string(kb[:]) allocation the former string key paid on every decrypt.
type replayKey [dnscryptcrypto.ClientMagicSize + dnscryptcrypto.NonceSize/2 + 8]byte

// replayEntry counts occurrences of one (client magic, client nonce half,
// client key prefix) inside the replay window.  Stored by pointer with an
// atomic count: the former value-type Get→count++→Set let N concurrent
// replays of one nonce all read the same count and all pass — multiplying
// the allowance by the replay burst size.
type replayEntry struct {
	ts    int64 // log.NowUnix() of the first occurrence in the window
	count atomic.Int64
}

// tcpMaxPaddingBudget is the worst-case TCP padding overhead of PadResponse:
// up to 256 bytes (§5.4.5, 1+sha256[0]) plus 64-byte alignment.
const tcpMaxPaddingBudget = 256 + 64

func (s *Server) encrypt(m *dns.Msg, q *dnscryptcrypto.EncryptedQuery, isUDP bool) (encrypted []byte, err error) {
	r := &dnscryptcrypto.EncryptedResponse{
		ESVersion: q.ESVersion,
		Nonce:     q.Nonce,
	}

	// Pre-packed cache-hit responses carry the complete DNS wire in m.Data
	// with empty RR sections.  m.Pack() would rebuild from those empty
	// fields (m.Data = m.Data[:Len()] then re-serialize) — truncating the
	// full response to header+question.  Serve the existing wire directly;
	// when Data is empty the fields path packs as usual.  The crypto layer
	// consumes the bare DNS message — strip Msg.Data's 2-byte length prefix.
	if len(m.Data) == 0 {
		err = m.Pack()
		if err != nil {
			return nil, fmt.Errorf("packing dns message: %w", err)
		}
	}
	packet := m.Data[dns.MsgPrefixSize:]

	maxWireLen := 0
	if isUDP {
		maxWireLen = q.ClientQueryLen
	}

	// §5.4.6 (UDP) & §5.4.7 (TCP) & §11.3 (PQ cert): truncate the DNS response
	// (TC=1) if the encrypted form won't fit within the transport budget.
	// The response MUST NOT be silently dropped — the client needs the TC
	// signal to retry (§5.4.6: "A resolver MUST NOT stay silent instead").
	budget := maxWireLen
	if !isUDP && budget == 0 {
		// §5.4.7: TCP encrypted responses MUST be SMALLER than 4096 bytes —
		// an exactly-4096-byte response violates the letter, so the budget
		// is the cap minus one.
		budget = dnscryptcrypto.MaxDNSUDPPacketSize - 1
	}
	if budget > 0 {
		// TCP responses use PadResponse (up to 256 bytes + 64-byte alignment) —
		// the actual wire size can be minOverhead + maxPadding larger than the
		// plaintext.  Reserve worst-case padding budget to stay under the 4096 cap.
		paddingBudget := 0
		if !isUDP {
			paddingBudget = tcpMaxPaddingBudget
		}
		for {
			minOverhead := dnscryptcrypto.MinResponseOverhead(q.ESVersion)
			if len(packet)+minOverhead+paddingBudget <= budget {
				break // fits
			}
			if m.Truncated {
				return nil, fmt.Errorf("%w: plaintext %d + overhead %d exceeds budget %d",
					dnscryptcrypto.ErrResponseTooLarge, len(packet), minOverhead, budget)
			}
			if log.IsDebug() {
				log.Debugf("DNSCRYPT: response (%d bytes + %d overhead) exceeds budget (%d bytes) — truncating with TC",
					len(packet), minOverhead, budget)
			}
			dnsutil.Truncate(m)
			if packErr := m.Pack(); packErr != nil {
				return nil, fmt.Errorf("packing truncated dns message: %w", packErr)
			}
			packet = m.Data[dns.MsgPrefixSize:]
		}
	}

	if q.ESVersion.IsPQ() {
		return s.encryptPQ(packet, q, r, maxWireLen)
	}

	// Reuse the shared key from decrypt when available — the query may
	// have matched a previous key pair during rotation overlap. Computing
	// with s.current() would encrypt with the wrong key.
	sharedKey := q.SharedKey
	if sharedKey == [dnscryptcrypto.SharedKeySize]byte{} {
		curr := s.current()
		if curr == nil {
			return nil, errors.New("no active key pair")
		}
		var err error
		sharedKey, err = dnscryptcrypto.ComputeSharedKey(dnscryptcrypto.XChacha20Poly1305, &curr.Classical.ResolverSk, &q.ClientPk)
		if err != nil {
			return nil, fmt.Errorf("computing shared key: %w", err)
		}
	}
	return r.Encrypt(packet, sharedKey, maxWireLen)
}

// encryptPQ encrypts a DNS response for a PQ query.  For initial queries it
// issues a resumption ticket in the response control block.
func (s *Server) encryptPQ(packet []byte, q *dnscryptcrypto.EncryptedQuery, r *dnscryptcrypto.EncryptedResponse, maxWireLen int) ([]byte, error) {
	var sharedKey [dnscryptcrypto.SharedKeySize]byte
	curr := s.current()
	if curr == nil {
		return nil, errors.New("no active key pair")
	}

	var err error
	if len(q.PQCiphertext) > 0 {
		// Reuse the shared key from decrypt when available — the client
		// reuses encapsulations and decryptPQInitial has already derived
		// it from the same (ct, serverPrivateKey) pair.
		if q.SharedKey != [dnscryptcrypto.SharedKeySize]byte{} {
			sharedKey = q.SharedKey
		} else {
			kemSS, kemErr := dnscryptcrypto.PQDecapsulate(q.PQCiphertext, curr.PQ.PqPrivateKey)
			if kemErr != nil {
				return nil, fmt.Errorf("decapsulating PQ ciphertext: %w", kemErr)
			}
			sharedKey, err = dnscryptcrypto.PQDeriveSharedKey(kemSS, q.ClientMagic, curr.PQ.PqCertContext, q.PQCiphertext)
			if err != nil {
				return nil, fmt.Errorf("deriving PQ shared key: %w", err)
			}
		}

		// Issue a resumption ticket.
		var resumeSecret [dnscryptcrypto.SharedKeySize]byte
		var pqErr error
		resumeSecret, pqErr = dnscryptcrypto.PQResumeSecret(sharedKey, q.ClientMagic, q.Nonce[:dnscryptcrypto.NonceSize/2])
		if pqErr != nil {
			return nil, fmt.Errorf("deriving PQ resume secret: %w", pqErr)
		}
		ticketExpiry := min(
			// The ticket must never authenticate past its certificate window:
			// cap the plaintext expiry by the issuing certificate's NotAfter (the
			// ts-end field already binds the ticket to that window; the window
			// match below enforces it too — the cap keeps the Expiry check strict
			// on its own for a short-lived certificate).
			curr.Classical.NotAfter, dnscryptcrypto.NowUnix32()+uint32(config.DefaultDNSCryptPQTicketLifetime/time.Second))
		peHash := dnscryptcrypto.ProfileExtensionHash()
		plaintext := dnscryptcrypto.EncodeTicketPlaintext(
			resumeSecret, q.ClientMagic, curr.Classical.Serial,
			curr.Classical.NotAfter, ticketExpiry, peHash,
		)
		var nonce [dnscryptcrypto.XchachaNonceSize]byte
		if _, randErr := rand.Read(nonce[:]); randErr != nil {
			return nil, fmt.Errorf("generating ticket nonce: %w", randErr)
		}
		// Seal with the current ticket-key generation — the immutable ring
		// is published atomically, so key and ID always pair (a torn pair
		// would seal a ticket the server itself cannot open).
		ring := s.ticketKeys.Load()
		sealed, err := dnscryptcrypto.PQSealTicket(ring.cur.key, ring.cur.id, nonce, plaintext)
		if err != nil {
			return nil, fmt.Errorf("sealing PQ ticket: %w", err)
		}
		r.PQControl = dnscryptcrypto.PQBuildControlBlock(sealed, uint32(config.DefaultDNSCryptPQTicketLifetime/time.Second))
		if log.IsDebug() {
			log.Debugf("DNSCRYPT: PQ ticket issued (expires in %ds)", config.DefaultDNSCryptPQTicketLifetime/time.Second)
		}
	} else {
		// Resumed query: use the shared key derived during decrypt.
		sharedKey = q.SharedKey
		if log.IsDebug() {
			log.Debugf("DNSCRYPT: PQ resumed response")
		}
	}

	return r.Encrypt(packet, sharedKey, maxWireLen)
}

// decrypt tries to decrypt the query: PQ resumed → PQ ciphertext → classical.
// Keys are tried newest-first to handle rotation overlap (§8).
func (s *Server) decrypt(b []byte) (msg *dns.Msg, query *dnscryptcrypto.EncryptedQuery, err error) {
	if len(b) < dnscryptcrypto.ClientMagicSize {
		return nil, nil, fmt.Errorf("packet too short (%d bytes)", len(b))
	}
	// PQ resumed queries don't carry a client magic — try them first.
	if len(b) >= dnscryptcrypto.PQResumeMagicLen && bytes.Equal(b[:dnscryptcrypto.PQResumeMagicLen], dnscryptcrypto.PQResumeMagic[:]) {
		if log.IsDebug() {
			log.Debugf("DNSCRYPT: PQ resumed query")
		}
		return s.decryptPQResumed(b)
	}

	var keysSnapshot []keyEntry
	var cacheSnapshot *lrumap.Map[[32]byte, [32]byte]
	// Lock-free snapshot — publishKeys() stores a fresh immutable view under
	// the write lock at every rotation.
	if ks := s.keySnapshot.Load(); ks != nil {
		keysSnapshot = ks.keys
		cacheSnapshot = ks.sharedKeyCache
	}

	// Try each key pair newest-first: PQ first, then classical.
	for _, k := range keysSnapshot {
		// Try PQ ciphertext.
		if bytes.Equal(b[:dnscryptcrypto.ClientMagicSize], k.pair.PQ.ClientMagic[:]) {
			if log.IsDebug() {
				log.Debugf("DNSCRYPT: PQ initial query")
			}
			query = &dnscryptcrypto.EncryptedQuery{
				ESVersion:      dnscryptcrypto.XWingPQ,
				ClientMagic:    k.pair.PQ.ClientMagic,
				PQCertContext:  k.pair.PQ.PqCertContext,
				ClientQueryLen: len(b),
			}
			var resolverSk [dnscryptcrypto.KeySize]byte
			copy(resolverSk[:], k.pair.PQ.PqPrivateKey)
			decrypted, decErr := query.Decrypt(b, resolverSk)
			if decErr == nil {
				msg = pool.DefaultMessage.Get()
				msg.Data = zdnsutil.WithWirePrefix(decrypted) // bare wire from the crypto layer
				if unpackErr := msg.Unpack(); unpackErr != nil {
					pool.DefaultMessage.Put(msg)
					return nil, nil, fmt.Errorf("unpacking dns message: %w", unpackErr)
				}
				if repErr := s.checkReplay(query); repErr != nil {
					pool.DefaultMessage.Put(msg)
					return nil, nil, repErr
				}
				return msg, query, nil
			}
		}

		// Try classical.
		if bytes.Equal(b[:dnscryptcrypto.ClientMagicSize], k.pair.Classical.ClientMagic[:]) {
			if log.IsDebug() {
				log.Debugf("DNSCRYPT: classical query")
			}
			query = &dnscryptcrypto.EncryptedQuery{
				ESVersion:      dnscryptcrypto.XChacha20Poly1305,
				ClientMagic:    k.pair.Classical.ClientMagic,
				ClientQueryLen: len(b),
			}
			decrypted, decErr := query.Decrypt(b, k.pair.Classical.ResolverSk)
			if decErr == nil {
				// RFC §8 shared-key cache: Decrypt derived this query's key
				// already — reuse it for the response and warm the cache for
				// the client's next query (a cache miss previously re-ran the
				// same X25519 a second time).
				cpk := query.ClientPk
				if _, ok := cacheSnapshot.Get(cpk); !ok {
					cacheSnapshot.Set(cpk, query.SharedKey)
				}
			}
			if decErr == nil {
				msg = pool.DefaultMessage.Get()
				msg.Data = zdnsutil.WithWirePrefix(decrypted) // bare wire from the crypto layer
				if unpackErr := msg.Unpack(); unpackErr != nil {
					pool.DefaultMessage.Put(msg)
					return nil, nil, fmt.Errorf("unpacking dns message: %w", unpackErr)
				}
				if repErr := s.checkReplay(query); repErr != nil {
					pool.DefaultMessage.Put(msg)
					return nil, nil, repErr
				}
				return msg, query, nil
			}
		}
	}
	return nil, nil, fmt.Errorf("decrypting query: no matching key (tried %d pairs)", len(keysSnapshot))
}

// openTicket opens a presented ticket with the ticket-key ring: the current
// generation first, then the previous — a ticket sealed just before a
// rotation is at most one renewal old, far above the DefaultDNSCryptPQTicketLifetime
// (600s) ceiling, so two generations cover every presentable ticket (§11.7).
// A ticket no generation opens fails the query (the caller turns it into a
// silent drop).
func (s *Server) openTicket(ticket []byte) ([]byte, error) {
	ring := s.ticketKeys.Load()
	plain, err := dnscryptcrypto.PQOpenTicket(&ring.cur.key, &ring.cur.id, ticket)
	if err != nil && ring.prev != nil {
		plain, err = dnscryptcrypto.PQOpenTicket(&ring.prev.key, &ring.prev.id, ticket)
	}
	return plain, err
}

// decryptPQResumed handles a resumed PQ query.  It tries each key pair's
// PQ certificate metadata (client magic, serial, NotAfter) to validate the ticket.
func (s *Server) decryptPQResumed(b []byte) (msg *dns.Msg, query *dnscryptcrypto.EncryptedQuery, err error) {
	ticket, nonceHalf, payloadOff, err := dnscryptcrypto.ParsePQResumedHeader(b)
	if err != nil {
		return nil, nil, fmt.Errorf("parsing PQ resumed query: %w", err)
	}

	ticketPlain, err := s.openTicket(ticket)
	if err != nil {
		return nil, nil, fmt.Errorf("opening PQ ticket: %w", err)
	}
	ticketInfo, err := dnscryptcrypto.DecodeTicketPlaintext(ticketPlain)
	if err != nil {
		return nil, nil, fmt.Errorf("decoding PQ ticket: %w", err)
	}
	// Enforce the ticket's profile/version binding here instead of
	// re-indexing the raw plaintext.
	if !bytes.Equal(ticketInfo.ESVersion[:], dnscryptcrypto.PQESVersion[:]) {
		return nil, nil, dnscryptcrypto.ErrPQInvalidTicket
	}
	if ticketInfo.Expiry < dnscryptcrypto.NowUnix32() {
		return nil, nil, dnscryptcrypto.ErrPQTicketExpired
	}

	peHash := dnscryptcrypto.ProfileExtensionHash()

	// Lock-free snapshot — see decrypt.
	var keysSnapshot []keyEntry
	if ks := s.keySnapshot.Load(); ks != nil {
		keysSnapshot = ks.keys
	}

	var matchedPair *dnscryptcrypto.CertPair
	for _, k := range keysSnapshot {
		if ticketInfo.ClientMagic == k.pair.PQ.ClientMagic &&
			ticketInfo.Serial == k.pair.Classical.Serial &&
			ticketInfo.TSEnd == k.pair.Classical.NotAfter &&
			bytes.Equal(ticketInfo.ProfileExtHash[:], peHash[:]) {
			matchedPair = k.pair
			break
		}
	}
	if matchedPair == nil {
		return nil, nil, dnscryptcrypto.ErrPQInvalidTicket
	}

	sharedKey, err := dnscryptcrypto.PQResumedSharedKey(ticketInfo.ResumeSecret, matchedPair.PQ.ClientMagic, nonceHalf, ticket)
	if err != nil {
		return nil, nil, fmt.Errorf("deriving PQ resumed shared key: %w", err)
	}

	query = &dnscryptcrypto.EncryptedQuery{
		ESVersion:      dnscryptcrypto.XWingPQ,
		ClientMagic:    matchedPair.PQ.ClientMagic,
		SharedKey:      sharedKey,
		ClientQueryLen: len(b),
	}
	copy(query.Nonce[:dnscryptcrypto.NonceSize/2], nonceHalf)
	query.PQTicket = ticket

	encrypted := b[payloadOff:]
	decrypted, err := query.DecryptPQResumedPayload(encrypted, sharedKey)
	if err != nil {
		return nil, nil, fmt.Errorf("decrypting resumed payload: %w", err)
	}
	msg = pool.DefaultMessage.Get()
	msg.Data = zdnsutil.WithWirePrefix(decrypted) // bare wire from the crypto layer
	err = msg.Unpack()
	if err != nil {
		pool.DefaultMessage.Put(msg)
		return nil, nil, fmt.Errorf("unpacking dns message: %w", err)
	}
	if repErr := s.checkReplay(query); repErr != nil {
		// The message is fully unpacked but never served — return it to the
		// pool like the unpack-failure branch above (the sibling decrypt
		// paths Put on exactly this error; a replayed datagram is
		// attacker-rate and would otherwise leak one Msg per occurrence).
		pool.DefaultMessage.Put(msg)
		return nil, nil, repErr
	}
	return msg, query, nil
}

// checkReplay bounds repeated identical encrypted queries.  DNSCrypt has no
// built-in replay protection (the reference server omits it) — a captured
// datagram could otherwise be replayed verbatim forever.  Legitimate UDP
// retransmits of an unanswered query resend the SAME encrypted bytes, so a
// small allowance (DefaultDNSCryptReplayAllow) is kept inside the window
// before occurrences are dropped; the LRU bound caps memory under a flood.
func (s *Server) checkReplay(q *dnscryptcrypto.EncryptedQuery) error {
	if s.replayCache == nil {
		return nil
	}
	var kb replayKey
	copy(kb[:dnscryptcrypto.ClientMagicSize], q.ClientMagic[:])
	off := dnscryptcrypto.ClientMagicSize
	off += copy(kb[off:off+dnscryptcrypto.NonceSize/2], q.Nonce[:dnscryptcrypto.NonceSize/2])
	copy(kb[off:], q.ClientPk[:8])
	key := kb

	now := log.NowUnix()
	window := int64(config.DefaultDNSCryptReplayWindow / time.Second)
	e, loaded := s.replayCache.LoadOrStore(key, &replayEntry{ts: now})
	if !loaded {
		// First occurrence in the window — count it on the freshly
		// installed entry.
		e.count.Add(1)
		return nil
	}
	if now-e.ts > window {
		// Window expired — restart with a fresh counter.  A Set-overwrite
		// racing a concurrent restart resets the count once at the expiry
		// boundary; the drift is bounded by that single instant.
		fresh := &replayEntry{ts: now}
		fresh.count.Store(1)
		s.replayCache.Set(key, fresh)
		return nil
	}
	if n := e.count.Add(1); n > config.DefaultDNSCryptReplayAllow {
		return fmt.Errorf("replayed query dropped (%d occurrences in %s)", n, config.DefaultDNSCryptReplayWindow)
	}
	return nil
}
