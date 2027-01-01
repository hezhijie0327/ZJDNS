// Cache entry storage: the Get/Set hot path, pre-packed entry
// materialisation (buildEntry), and the internal cacheEntry representation.
package cache

import (
	"encoding/binary"
	"sync"
	"sync/atomic"
	"zjdns/config"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/log"
	"zjdns/internal/pool"
	"zjdns/internal/ttl"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// cacheEntry is one cached DNS response.  msgWire is the pre-packed response
// (format 0x03) with TTL-offset table.  TTL expiry is checked lazily on read.
type cacheEntry struct {
	msgWire   []byte
	ts        int64 // log.NowUnix() at store
	ttl       int
	validated bool
	// scope is the authoritative ECS scope prefix (RFC 7871 §7.3.1), masked
	// to the entry's address family; 0 = authoritative silent (general
	// within the queried prefix).
	scope uint8
	// noDNSSEC caches the proof-stripped wire twin (RFC 4035 §4.3) for
	// signed entries whose qtype is not itself a DNSSEC type, so a DO=0
	// hit serves the direct-wire fast path instead of the per-hit
	// Unpack+filter of the raw wire.  nil for unsigned entries, DNSSEC-type
	// entries and rows reloaded from the unified state file (the twin is
	// memory-only).  The offsets copy is NOT pool-owned — readers clone
	// into the TTL-offset pool per hit, same contract as sorted.
	noDNSSECWire    []byte
	noDNSSECOffsets []uint16
	// sorted caches the latency-sorted wire for A/AAAA entries so every
	// cache hit skips the Unpack + sort + maps; rebuilt whenever the
	// latency-table generation moves.  The offsets copy is NOT pool-owned —
	// readers clone into the TTL-offset pool per hit.
	sorted atomic.Pointer[latencySortedWire]
}

// entryPool recycles the per-hit *Entry shell.  The wire and TTL offsets it
// hands out already come from their own pools; the struct itself was the one
// uncycled allocation on the direct-serve path (~150 B per hit).
var entryPool = sync.Pool{New: func() any { return new(Entry) }}

// AcquireEntry returns a zeroed pooled Entry.  The caller owns it until
// ReleaseEntry.
func AcquireEntry() *Entry {
	e := entryPool.Get().(*Entry)
	*e = Entry{}
	return e
}

// ReleaseEntry returns the Entry's shell to the pool.  Every consumer must
// release once the response is built: the wire moved into msg.Data (its
// lifetime rides Message.Put's wire pool) or was returned by the caller, the
// offsets went back through ReleaseOffsets, and the record sections either
// alias caller slices or were detached — clearing the struct drops the
// references, so a late reader of a released Entry observes a zero value
// instead of dangling pooled memory.
func ReleaseEntry(e *Entry) {
	if e == nil {
		return
	}
	*e = Entry{}
	entryPool.Put(e)
}

// servesBucket reports the RFC 7871 §7.3.1/§7.3.2 serve tolerance for a hit
// on cache key bucket `bucket` (the key's ECS prefix).  An exact-key hit
// (same SOURCE PREFIX-LENGTH after the §7.1.1 cap) may always serve: §7.3.1
// cases 1/2 mark the entry valid across the bucket, case 3 (SCOPE longer
// than SOURCE) restricts the entry to queries with exactly the same source
// prefix — which an exact hit is: the §7.1.1 cap masks both the stored and
// the queried address to the same cacheable prefix, so same-key clients are
// the RFC's "same source prefix" queries (sub-cap distinctions are erased
// by the operator's cap choice, not by this gate).  A coarser fallback hit
// serves only when
// the stored scope is not finer than the bucket: the scope block then
// contains the whole matched bucket, so the answer is valid for any client
// address inside it.  A scope of 0 (authoritative silent, §7.3.1) never
// blocks — matching the implicit "valid within the queried prefix" rule.
func (ce *cacheEntry) servesBucket(bucket uint8, exact bool) bool {
	return exact || ce.scope <= bucket
}

// Get retrieves a cached DNS response by decompressing and unpacking the stored
// wire format. Returns the entry, whether it was found, and whether it's expired.
// The caller must pass a canonical qname (dnsutil.Canonical).
//
// On a memory miss the disk spill tier is consulted; a fresh spill hit is
// promoted back into memory (which may itself evict the LRU tail — that
// entry spills to disk in turn).
func (s *Cache) Get(qname string, qtype, qclass uint16, ecs *config.ECSOption) (*Entry, bool, bool) {
	// Canonicalize to match Set's key form (mixed-case or dot-less callers
	// must hit); ASCIIFold is allocation-free when the name is already
	// canonical — the pipeline's steady state.
	qname = dnsutil.Canonical(qname)
	// ECS fallback candidates from most to least specific — the first hit is
	// the most specific match.  Stack-allocated (1 exact + up to 4 masked
	// standard prefixes).
	var cand [5]cacheKey
	cand[0].setECS(ecs)
	n := 1
	if ecs != nil {
		standardPrefixes := ipv4FallbackPrefixes
		if ecs.Address.To4() == nil {
			standardPrefixes = ipv6FallbackPrefixes
		}
		for _, p := range standardPrefixes {
			if p >= int(cand[0].ecsPref) {
				continue // never coarser than the (capped) exact key
			}
			c := cand[0]
			c.ecsPref = uint8(p) //nolint:gosec // G115: bounded by the standard-prefix tables
			c.mask(p)
			cand[n] = c
			n++
		}
	}
	for i := range n {
		key := cand[i]
		key.qname, key.qtype, key.qclass = qname, qtype, qclass
		exact := i == 0
		if ce, ok := s.entries.Get(key); ok {
			// RFC 7871 §7.3.1/§7.3.2 serve tolerance (servesBucket): a
			// scoped entry must not answer a coarser-bucket lookup whose
			// client subnet the authoritative scope does not cover.
			if !ce.servesBucket(key.ecsPref, exact) {
				continue
			}
			entry, found, expired := s.buildEntry(ce, ce.ts, ce.ttl, ce.validated, ce.msgWire, qname, qtype)
			if !found {
				// Corrupt BLOB — self-heal instead of warn-per-read: the
				// next query for this key re-fetches from upstream.
				s.entries.DeleteNoEvict(key) // self-heal: OnEvict would re-spill the corrupt copy
			}
			return entry, found, expired
		}
		if s.spill != nil {
			// readSpill, not getFromSpill: a candidate whose serve
			// tolerance fails (RFC 7871 §7.3.1) must not buy a memory
			// insert with its disk read.  A candidate the lookup CAN serve
			// promotes back into memory after the gate — the two-tier LRU
			// contract: a hot entry evicted to disk returns on its next
			// lookup.
			if entry, found := s.readSpill(key); found {
				if !entry.servesBucket(key.ecsPref, exact) {
					continue
				}
				s.entries.Set(key, entry)
				e, ok2, expired := s.buildEntry(entry, entry.ts, entry.ttl, entry.validated, entry.msgWire, qname, qtype)
				if !ok2 {
					s.spill.Delete(key.encode())
					s.entries.DeleteNoEvict(key) // self-heal: OnEvict would re-spill the corrupt copy
				}
				return e, ok2, expired
			}
		}
	}
	if log.IsDebug() {
		log.Debugf("CACHE: miss for %s (type=%d)", qname, qtype)
	}
	return nil, false, false
}

// GetTypes retrieves the entries for exactly two qtypes of one qname (NS
// A/AAAA address lookups).  ECS is not supported — entries are matched on
// the empty ECS candidate — and the qname is canonicalized internally (the
// same contract as Get; passing a canonical qname costs nothing).
func (s *Cache) GetTypes(qname string, qclass uint16, qtypes [2]uint16) (entries [2]*Entry, found, expired [2]bool) {
	// Canonicalize to match Set's key form (same contract as Get).
	qname = dnsutil.Canonical(qname)
	for i, qt := range qtypes {
		key := cacheKey{qname: qname, qtype: qt, qclass: qclass}
		if ce, ok := s.entries.Get(key); ok {
			entries[i], found[i], expired[i] = s.buildEntry(ce, ce.ts, ce.ttl, ce.validated, ce.msgWire, qname, qt)
			if !found[i] {
				s.entries.DeleteNoEvict(key) // corrupt BLOB — self-heal; no re-spill
			}
			continue
		}
		if s.spill != nil {
			if ce, ok := s.getFromSpill(key); ok {
				entries[i], found[i], expired[i] = s.buildEntry(ce, ce.ts, ce.ttl, ce.validated, ce.msgWire, qname, qt)
				if !found[i] {
					s.spill.Delete(key.encode())
					s.entries.DeleteNoEvict(key) // self-heal: OnEvict would re-spill the corrupt copy
				}
			}
		}
	}
	return entries, found, expired
}

// buildEntry parses a stored BLOB (pre-packed) into an Entry, applying
// latency sorting.  Returns (entry, found, expired); found=false on corrupt
// data.
func (s *Cache) buildEntry(ce *cacheEntry, ts int64, entryTTL int, validated bool, msgWire []byte, qname string, qtype uint16) (*Entry, bool, bool) {
	// Header needs 5 bytes: format marker + scope + flags + 2-byte offset
	// count (read at [3:5] below) — a 3-4 byte BLOB is corrupt, not a panic.
	if len(msgWire) < 5 {
		return nil, false, false
	}

	// Single live format:
	//   [0x03] [1:scope] [1:flags] [2:num_offsets] [2 each: TTL offset] [wire]
	// flags bit 7 = compact-restored NXDOMAIN (RFC 9824 §5.1), bit 6 =
	// has-DNSSEC.  No legacy compatibility is kept — a foreign or corrupt
	// BLOB (format 0x02 rows included) is treated as a miss.  The marker
	// byte plus the structural checks (table fit; every offset addressing a
	// full TTL field inside the FINAL wire, post-decompression) reject
	// raw/misparsed wires and accept the writer's full domain, including
	// entries with more than 255 RRs.
	if msgWire[0] != cacheFormatPrePacked {
		return nil, false, false
	}
	entryScope := msgWire[1]
	entryCompact := msgWire[2]&blobFlagCompact != 0
	entryHasDNSSEC := msgWire[2]&blobFlagDNSSEC != 0
	entryADSuppressed := msgWire[2]&blobFlagADSuppressed != 0
	numOffsets := int(binary.BigEndian.Uint16(msgWire[3:5]))
	wireStart := 5 + numOffsets*2
	if wireStart > len(msgWire) {
		log.Debugf("CACHE: corrupt entry (name=%s type=%d) — %d offsets do not fit %d bytes", qname, qtype, numOffsets, len(msgWire))
		return nil, false, false
	}
	var offsets []uint16
	if numOffsets > 0 {
		offsets = AcquireTTLOffsets(numOffsets)
		for i := range numOffsets {
			offsets[i] = binary.BigEndian.Uint16(msgWire[5+i*2:])
		}
	}
	wire := msgWire[wireStart:]
	// A DNS message header alone is 12 bytes — a shorter wire is corrupt
	// (truncated spill write) and must degrade to a miss, never reach the
	// serve path's wire[3] header reads.
	if len(wire) < dns.MsgHeaderSize {
		ReleaseTTLOffsets(offsets)
		log.Debugf("CACHE: corrupt entry (name=%s type=%d) — wire %d bytes, below the 12-byte header", qname, qtype, len(wire))
		return nil, false, false
	}

	// Threshold decompression.
	var owned []byte
	if isZstdCompressed(wire) {
		dbuf, ok := decompressBufPool.Get().(*[]byte)
		if !ok {
			b := make([]byte, 0, decompressBufCap)
			dbuf = &b
		}
		var err error
		wire, err = zdnsutil.Decompress(wire, *dbuf)
		if err != nil {
			ReleaseTTLOffsets(offsets)
			decompressBufPool.Put(dbuf)
			// Debug, not Warn: a corrupt BLOB is dropped by the caller
			// (self-healing delete), so this fires once per corrupt entry,
			// not per read.
			log.Debugf("CACHE: wire decompression for entry (name=%s type=%d) failed: %v", qname, qtype, err)
			return nil, false, false
		}
		defer decompressBufPool.Put(dbuf)
		// Copy out of the pool buffer into the response-wire pool class.
		// No clear on either pool: DecodeAll appends at [:0] (never reads
		// the destination tail) and the copy below overwrites all of owned,
		// so a memset per decompressed hit (4 KB + 2 KB) was pure cost.
		owned = pool.AcquireWire(len(wire))
		copy(owned, wire)
	} else {
		// The cache entry's msgWire is SHARED across concurrent Gets (one
		// *cacheEntry per LRU slot) and the serve path mutates it in place
		// (buildFromPrePacked deducts TTLs via the offset table) — handing
		// out the shared slice would let one query corrupt another's TTLs
		// and race its writes.  Copy per hit into the pooled wire class;
		// the copy is recycled by Message.Put after the response is written.
		owned = pool.AcquireWire(len(wire))
		copy(owned, wire)
	}
	// Each offset must address a complete TTL field (4 bytes) inside the
	// FINAL wire (post-decompression — the table indexes the uncompressed
	// layout).  A corrupt value degrades to a cache miss, never a
	// slice-bounds panic on the serve path.
	for _, off := range offsets {
		if int(off)+4 > len(owned) {
			ReleaseTTLOffsets(offsets)
			pool.ReleaseWire(owned)
			log.Debugf("CACHE: corrupt entry (name=%s type=%d) — TTL offset %d out of wire range (%d)", qname, qtype, off, len(owned))
			return nil, false, false
		}
	}
	entry := AcquireEntry()
	entry.Timestamp = ts
	entry.TTL = entryTTL
	entry.Validated = validated
	entry.Scope = entryScope
	entry.CompactRestored = entryCompact
	entry.ADSuppressed = entryADSuppressed
	entry.ResponseWire = owned
	entry.TTLOffsets = offsets
	entry.HasDNSSEC = entryHasDNSSEC
	// The stripped twin is per-hit pooled memory like the raw wire: the
	// stored twin is shared across concurrent Gets and the serve path
	// patches it in place (TTLs, question case).
	if ce != nil && ce.noDNSSECWire != nil {
		entry.NoDNSSECWire = pool.AcquireWire(len(ce.noDNSSECWire))
		copy(entry.NoDNSSECWire, ce.noDNSSECWire)
		entry.NoDNSSECOffsets = clonePooledOffsets(ce.noDNSSECOffsets)
	}
	// When latency data is available, sort A/AAAA records and
	// rebuild ResponseWire so the pre-packed response serves IPs
	// in latency order.  This is the only path that mutates
	// ResponseWire after Set() — latency data may arrive after the
	// entry was stored.
	// Latency sorting reorders only A/AAAA answers — every other qtype
	// (TXT, MX, DNSKEY, ...) paid the full Unpack + clone + map allocs for
	// a sort that could never change the wire.
	if s.hasLatencyData.Load() && (qtype == dns.TypeA || qtype == dns.TypeAAAA) {
		// Sorted-wire fast path: when this entry was already sorted under
		// the current latency-table generation, serve the cached result —
		// the per-hit Unpack + sort + maps were the dominant cost of a
		// multi-answer A/AAAA cache hit (3× CPU, 6× allocs at 8 answers).
		gen := s.latencyGen.Load()
		if ce != nil {
			if blob := ce.sorted.Load(); blob != nil && blob.version == gen {
				// The freshly materialized wire/offsets pair is superseded by
				// the sorted copy — return both to their pools instead of
				// abandoning them to the GC on every fast-path hit.
				pool.ReleaseWire(owned)
				ReleaseTTLOffsets(offsets)
				fastWire := pool.AcquireWire(len(blob.wire))
				copy(fastWire, blob.wire)
				fast := AcquireEntry()
				fast.Timestamp = ts
				fast.TTL = entryTTL
				fast.Validated = validated
				fast.Scope = entryScope
				fast.CompactRestored = entryCompact
				fast.ADSuppressed = entryADSuppressed
				fast.ResponseWire = fastWire
				fast.TTLOffsets = clonePooledOffsets(blob.offsets)
				fast.HasDNSSEC = entryHasDNSSEC
				// The generic shell already carries the per-hit twin pair —
				// move it instead of re-copying, or the pooled buffers are
				// orphaned to the GC by ReleaseEntry below.
				fast.NoDNSSECWire = entry.NoDNSSECWire
				fast.NoDNSSECOffsets = entry.NoDNSSECOffsets
				entry.NoDNSSECWire = nil
				entry.NoDNSSECOffsets = nil
				// The generic path's shell is superseded — recycle it (its
				// wire and offsets were released above), or entryPool drains
				// by one shell per fast-path hit.
				ReleaseEntry(entry)
				return fast, true, ttl.IsExpired(ts, entryTTL)
			}
		}
		if err := entry.Unpack(); err != nil {
			log.Debugf("CACHE: latency sort unpack failed (name=%s type=%d): %v", qname, qtype, err) // corrupt wire — served unsorted
		}
		if s.sortAnswerByLatency(entry) && len(entry.Answer) > 0 {
			entry.rebuildResponseWire()
		}
		// Cache the sorted pair for same-generation hits (bounded: large
		// wires re-sort per hit instead of doubling memory).
		if ce != nil && len(entry.ResponseWire) <= maxSortedWireCache && entry.TTLOffsets != nil {
			wcopy := make([]byte, len(entry.ResponseWire))
			copy(wcopy, entry.ResponseWire)
			ocopy := make([]uint16, len(entry.TTLOffsets))
			copy(ocopy, entry.TTLOffsets)
			ce.sorted.Store(&latencySortedWire{wire: wcopy, offsets: ocopy, version: gen})
		}
	}
	isExpired := ttl.IsExpired(ts, entryTTL)
	return entry, true, isExpired
}

// Set stores a DNS response in the cache.  Wire format is zstd-compressed
// above the threshold.  Prep work (TTL calculation, wire packing, zstd
// compression) runs before the synchronous in-memory write.  Entries stored
// through Set carry no response metadata (EntryMeta zero value) — producers
// holding the upstream response's ECS scope / compact-restored mark call
// SetWithMeta.
func (s *Cache) Set(qname string, qtype, qclass uint16, ecs *config.ECSOption,
	answer, authority, additional []dns.RR, validated bool, rcode uint16,
) {
	s.SetWithMeta(qname, qtype, qclass, ecs, answer, authority, additional, validated, rcode, EntryMeta{})
}

// SetWithMeta stores a DNS response like Set and additionally records the
// response metadata: the authoritative's ECS SCOPE prefix (RFC 7871 §7.3.1 —
// masked to the entry's address family; 0 when the upstream sent no ECS
// option, the implicitly-general-within-the-queried-prefix case) and the
// compact-restored NXDOMAIN mark (RFC 9824 §5.1).
func (s *Cache) SetWithMeta(qname string, qtype, qclass uint16, ecs *config.ECSOption,
	answer, authority, additional []dns.RR, validated bool, rcode uint16, meta EntryMeta,
) {
	// RFC 7871 §7.3.1: tie the entry to the authoritative scope per address
	// family, masked to the family's bit width.  A scope without a keyed ECS
	// prefix (no client ECS, or no address) is meaningless — record 0 (the
	// §7.3.1 authoritative-silent case: general within the queried prefix).
	scope := uint8(0)
	if meta.Scope > 0 && ecs != nil && len(ecs.Address) > 0 {
		scope = min(meta.Scope, uint8(len(ecs.Address)*8)) //nolint:gosec // G115: 4/16-byte address → 32/128 bits, fits uint8
	}

	// ── Prep work ────────────────────────────────────────────────────────
	now := log.NowUnix()
	entryTTL := cacheTTL(answer, authority, additional)
	if entryTTL <= 0 {
		// Literal zero TTL (an MSB-set TTL is positive per RFC 8767 §4 and
		// capped in cacheTTL) or a negative response without an SOA
		// (RFC 2308 §5) — nothing to cache.
		return
	}

	// Canonicalize before the key is built: recursive-walk callers pass
	// case-echoing glue names (Fqdn only appends the dot), and a
	// mixed-case key would be unreachable from the (always lowercase)
	// client lookup path.
	qname = dnsutil.Canonical(qname)
	var key cacheKey
	key.qname, key.qtype, key.qclass = qname, qtype, qclass
	key.setECS(ecs)

	// RFC 8020: a cacheable NXDOMAIN cuts the name's whole subtree.  Pure
	// negatives only — a CNAME chain's NXDOMAIN belongs to the chain's final
	// target (RFC 6604), so the original qname (which exists) must not cut.
	// Compact-restored NXDOMAINs (RFC 9824 §5.1) are excluded: §6 of that
	// RFC precludes RFC 8020 synthesis from compact answers, and serving a
	// compact-restored denial as an NXDOMAIN cut would hand the compact
	// rcode to clients that never signaled CO.
	if rcode == dns.RcodeNameError && len(answer) == 0 && qclass == dns.ClassINET && s.nxNames != nil && !meta.CompactRestored {
		s.indexNXDOMAIN(qname, entryTTL, authority, now, validated)
	}

	// Strip EDNS OPT pseudo-record from additional before caching
	// (padding and other EDNS options have no semantic value and waste
	// storage space, up to 468 bytes per encrypted response). The
	// single-pass clone+filter below avoids a second deep copy of the input;
	// the fold rides the same pass.
	additional = cloneFoldNoOPT(additional)

	// Clone records to prevent downstream mutations (e.g. TTL deduction in
	// the response path rewriting rr.Header()) from corrupting the cache,
	// folding owner/rdata case in the same walk: the upstream may echo a
	// CapsGuard-randomized question case into record owners via compression
	// pointers (draft-vixie-dnsext-dns0x20-00 §5.4), and canonical owners are
	// the cache-key contract (records folded by the resolver fold to a
	// no-op here).
	answer = zdnsutil.CloneRRsFolded(answer)
	authority = zdnsutil.CloneRRsFolded(authority)

	// NOTE: the stored wire keeps the RAW records (DNSSEC proofs included —
	// upstream queries always carry DO=1 per RFC 3225 §3, and the cache key
	// never splits on the client's DO bit — see buildCacheKey).  DNSSEC
	// filtering for DO=0 clients happens at SERVE time (the BLOB's
	// has-DNSSEC flag + ProcessRecords in the Response middleware) so the
	// zone-key cache (CacheZoneKeys) keeps its raw content.

	// Sort A/AAAA records by latency before packing — the pre-packed
	// wire preserves this order and serves it directly without re-sorting.
	if s.hasLatencyData.Load() && len(answer) > 1 && (qtype == dns.TypeA || qtype == dns.TypeAAAA) {
		tmp := &Entry{Answer: answer}
		s.sortAnswerByLatency(tmp)
		answer = tmp.Answer
	}

	// Build a complete DNS response message and pack it so the cache-hit
	// path can serve the wire directly (skipping Unpack+Pack).  The question
	// section uses the canonical qname and the original qtype/qclass — the
	// response echoes them exactly per RFC 1035 §4.1.2 (unknown types ride
	// RFC 3597 via SetQuestionAny; the fork's SetQuestion-only path packed
	// such entries with an EMPTY question section).  msg.Data is preset to a
	// pooled pack buffer — Pack reuses its capacity, so responses up to
	// UDPBufferSize pack allocation-free.
	msg := pool.DefaultMessage.Get()
	msg.Data = pool.AcquirePackBuf()
	// The question section (RFC 1035 §4.1.2: the response echoes the
	// question).  An RFC 3597 RR carries any type — packQuestion reads only
	// Name/QTYPE/Class, so the wire bytes match the type-RR form the fork's
	// SetQuestion produces for known types; unknown types previously packed
	// with an EMPTY question section (fork SetQuestion returns nil for them).
	// Built directly: SetQuestion also draws a crypto/rand message ID per
	// call that this wire never uses — the ID is a placeholder, every serve
	// path writes the client's ID (BuildPrePackedResponse /
	// UnpackPrePackedForModify).
	msg.Question = []dns.RR{&dns.RFC3597{Hdr: dns.Header{Name: qname, Class: qclass}, RRType: qtype}}
	// The pre-packed wire is served verbatim on cache hits (both the
	// direct-wire fast path and the Unpack path re-derive header flags from
	// the stored wire) — the fields the serve path does not re-derive: RD
	// and CD are re-applied per request at serve time (BuildPrePackedResponse
	// + the Response middleware), RA and the RCODE come from here (NXDOMAIN
	// entries must not be served as NODATA on a hit). AD is deliberately NOT
	// baked into the wire: RFC 6840 §5.8 forbids asserting validation to a
	// requester that did not set DO/AD — the serve path applies the gated AD
	// instead.
	msg.Response = true
	msg.RecursionDesired = true
	msg.RecursionAvailable = true
	msg.Rcode = rcode
	msg.Answer = answer
	msg.Ns = authority
	msg.Extra = additional
	if err := msg.Pack(); err != nil {
		log.Debugf("CACHE: skipping cache write for %s (type=%d): pack failed: %v", qname, qtype, err)
		pool.DefaultMessage.Put(msg)
		return
	}
	// Per-entry byte ceiling: the tier limits count entries, not bytes, so
	// without this gate a hostile or broken upstream steering 64KB responses
	// into the cache multiplies the documented memory envelope by the
	// max-response size.  Legitimate traffic never approaches the ceiling
	// (DNSKEY RRsets of the largest signed zones stay an order of magnitude
	// below it); oversized responses still serve, they just bypass the
	// cache.
	if len(msg.Data) > config.DefaultMaxCacheEntryBytes {
		if log.IsDebug() {
			log.Debugf("CACHE: skipping cache write for %s (type=%d): %d bytes exceeds the %d-byte entry ceiling", qname, qtype, len(msg.Data), config.DefaultMaxCacheEntryBytes)
		}
		pool.DefaultMessage.Put(msg)
		return
	}

	// One wire walk over the packed response: the TTL-offset table and the
	// DO=0 serve-gate's has-DNSSEC flag come from the same pass.  Both must
	// be extracted BEFORE the Put below — Message.Put zeroes the struct
	// (*msg = dns.Msg{}), so msg.Data reads as nil afterwards.
	ttlOffsets, hasDNSSEC := scanWireRRs(msg.Data[dns.MsgPrefixSize:])

	// Build the pre-packed BLOB:
	//   [0x03] [1:scope] [1:flags] [2:num_offsets] [2 each:offset] [wire]
	// The wire portion may be zstd-compressed if above threshold.
	packedWire := msg.Data
	wire := packedWire
	if len(wire) > config.DefaultCompressionThreshold {
		wire = zdnsutil.Compress(wire)
	}
	msg.Data = nil
	pool.DefaultMessage.Put(msg)

	// Build the BLOB with exact-size preallocation — a bytes.Buffer would
	// grow geometrically and copy.  [0x03] [1:scope] [1:flags] [2:num_offsets] [2 each:offset] [wire]
	// The flags byte carries the compact-restored mark (RFC 9824 §5.1) and
	// the has-DNSSEC flag, precomputed here so the DO=0 serve gate never
	// re-scans the wire per hit; the offset count is bounded by
	// (wire size / min RR size) ≈ 5.4k, far below 2^16.
	field := uint16(len(ttlOffsets)) //nolint:gosec // G115: offset count bounded by wire size / min RR size (< 2^16)
	msgWire := make([]byte, 0, 5+2*len(ttlOffsets)+len(wire))
	msgWire = append(msgWire, cacheFormatPrePacked, scope)
	var flags byte
	if meta.CompactRestored {
		flags |= blobFlagCompact
	}
	if hasDNSSEC {
		flags |= blobFlagDNSSEC
	}
	if meta.ADSuppressed {
		flags |= blobFlagADSuppressed
	}
	msgWire = append(msgWire, flags)
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], field) //nolint:gosec // G115: offset count bounded by RR count
	msgWire = append(msgWire, lenBuf[:]...)
	for _, off := range ttlOffsets {
		binary.BigEndian.PutUint16(lenBuf[:], off)
		msgWire = append(msgWire, lenBuf[:]...)
	}
	msgWire = append(msgWire, wire...)
	ReleaseTTLOffsets(ttlOffsets)
	// The pack buffer is dead now — the BLOB copied (or compressed out of)
	// its bytes.  Releasing it before the copy handed a live buffer back to
	// the pool: the next Set's Pack raced this goroutine's final append
	// (caught by -race on concurrent Sets).  Release the ORIGINAL pack
	// allocation, not the compressed slice — Compress may return its own
	// array whose capacity could collide with the pack class.
	pool.ReleasePackBuf(packedWire)

	// ── Proof-stripped twin (RFC 4035 §4.3) ────────────────────────────────
	// Signed entries whose qtype is not itself a DNSSEC type get a second
	// packed wire with the five proof types filtered out: a DO=0 hit serves
	// it straight off the direct-wire fast path instead of paying the
	// per-hit Unpack+filter of the raw wire (measured: that path carried
	// ~1KB of per-query allocations on RRSIG-heavy answers).  Memory-only —
	// the BLOB (and the unified state file) keeps the raw wire alone, so
	// entries reloaded from disk serve DO=0 through the generic path.
	var noDNSSECWire []byte
	var noDNSSECOffsets []uint16
	if hasDNSSEC && !dnssecQtype(qtype) {
		noDNSSECWire, noDNSSECOffsets = packStrippedWire(qname, qtype, qclass, rcode, answer, authority, additional)
	}

	// ── Synchronous memory write ───────────────────────────────────────────
	// Set is immediately visible to Get — no async layer needed.
	s.entries.Set(key, &cacheEntry{
		msgWire: msgWire, ts: now, ttl: entryTTL, validated: validated, scope: scope,
		noDNSSECWire: noDNSSECWire, noDNSSECOffsets: noDNSSECOffsets,
	})
}

// dnssecQtype reports whether qtype names a DNSSEC proof type itself —
// RFC 4035 §3.2.1: never strip what the query explicitly asked for, so such
// entries get no stripped twin (the raw wire IS the answer).  The private
// zone-key namespace (TYPE65534) is DNSKEY+RRSIG by construction: a twin
// would strip the answer empty, so it is excluded outright.
func dnssecQtype(qtype uint16) bool {
	// TYPE65534 — the private zone-key namespace (dnssec.CacheZoneKeys),
	// DNSKEY+RRSIG by construction; the five proof types share
	// dnssecProofType's list so a sixth proof type lands in both readers.
	return qtype == 65534 || dnssecProofType(qtype)
}

// packStrippedWire packs the response again with the DNSSEC proof types
// (RRSIG/NSEC/NSEC3/DNSKEY/DS — the DO=0 filter set the serve path applies,
// RFC 4035 §4.3) removed from every section, and returns the packed wire
// with its TTL-offset table.  The wire keeps the raw wire's header flags and
// question; the sections share the caller's slices (never mutated — the
// filter allocates a fresh slice only when a proof is present).  Offsets is
// a stable (non-pool) copy: it lives in the cacheEntry, readers clone into
// the TTL-offset pool per hit.
func packStrippedWire(qname string, qtype, qclass, rcode uint16, answer, authority, additional []dns.RR) (wire []byte, offsets []uint16) {
	strip := func(rrs []dns.RR) []dns.RR {
		n := 0
		for _, rr := range rrs {
			if !dnssecProofType(dns.RRToType(rr)) {
				n++
			}
		}
		if n == len(rrs) {
			return rrs // nothing to strip — share the slice
		}
		out := make([]dns.RR, 0, n)
		for _, rr := range rrs {
			if !dnssecProofType(dns.RRToType(rr)) {
				out = append(out, rr)
			}
		}
		return out
	}
	msg := pool.DefaultMessage.Get()
	msg.Data = pool.AcquirePackBuf()
	msg.Question = []dns.RR{&dns.RFC3597{Hdr: dns.Header{Name: qname, Class: qclass}, RRType: qtype}}
	msg.Response = true
	msg.RecursionDesired = true
	msg.RecursionAvailable = true
	msg.Rcode = rcode
	msg.Answer = strip(answer)
	msg.Ns = strip(authority)
	msg.Extra = strip(additional)
	if err := msg.Pack(); err != nil {
		// The raw wire packed, so this cannot fail on any input the Set
		// path accepts — a bug, not a data condition.  Skip the twin; the
		// generic DO=0 path keeps serving correctly.
		log.Debugf("CACHE: stripped twin pack failed for %s (type=%d): %v", qname, qtype, err)
		msg.Data = nil
		pool.DefaultMessage.Put(msg)
		return nil, nil
	}
	wire = msg.Data
	msg.Data = nil
	pool.DefaultMessage.Put(msg)
	scanned, _ := scanWireRRs(wire[dns.MsgPrefixSize:])
	offsets = make([]uint16, len(scanned))
	copy(offsets, scanned)
	ReleaseTTLOffsets(scanned)
	// The twin lives for the entry's whole lifetime — an exact-size copy,
	// or a ~300B answer pins the 1232B pack-buffer class it packed into.
	stored := make([]byte, len(wire))
	copy(stored, wire)
	pool.ReleasePackBuf(wire)
	return stored, offsets
}

// dnssecProofType reports whether typ is one of the five proof types the
// DO=0 serve path filters (RFC 4035 §4.3).
func dnssecProofType(typ uint16) bool {
	switch typ {
	case dns.TypeRRSIG, dns.TypeNSEC, dns.TypeNSEC3, dns.TypeDNSKEY, dns.TypeDS:
		return true
	}
	return false
}

// ── Set-path helpers ──────────────────────────────────────────────────────
