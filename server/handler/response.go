package handler

import (
	"encoding/binary"
	"zjdns/cache"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/pool"
	"zjdns/internal/ttl"

	"codeberg.org/miekg/dns"
)

// BuildResponseMsg creates a basic DNS response message from a request.
// It sets the QR bit, copies the question section, and fills in
// Authoritative=false and RecursionAvailable=true.
func BuildResponseMsg(req *dns.Msg) *dns.Msg {
	msg := pool.DefaultMessage.Get()

	switch {
	case req != nil && len(req.Question) > 0:
		zdnsutil.SetReply(msg, req)
	case req != nil:
		msg.Response = true
		msg.Rcode = dns.RcodeFormatError
	default:
		msg.Response = true
	}

	msg.Authoritative = false
	msg.RecursionAvailable = true
	return msg
}

// ClientUnderstandsAD reports whether the requester indicated DNSSEC
// awareness via the DO or AD bit — RFC 6840 §5.8 gates the response AD bit
// on it: a resolver MUST NOT assert validation to a client that never
// asked for DNSSEC semantics.
func ClientUnderstandsAD(req *dns.Msg) bool {
	return req != nil && (req.Security || req.AuthenticatedData)
}

// DNSSECIncluded reports whether DNSSEC records must be kept in the
// response for this query: the client set DO, or the QTYPE itself is a
// DNSSEC type — RFC 4035 §3.2.1: never strip what the query explicitly
// asked for, even for a DO=0 client.
func DNSSECIncluded(qctx *QueryContext) bool {
	if qctx.ClientRequestedDNSSEC {
		return true
	}
	switch qctx.Qtype {
	case dns.TypeRRSIG, dns.TypeNSEC, dns.TypeNSEC3, dns.TypeDNSKEY, dns.TypeDS:
		return true
	}
	return false
}

// BuildPrePackedResponse adjusts TTLs in a cache entry's pre-packed response
// wire, restores the client's original question case, and returns a dns.Msg
// with Data already populated — the Response middleware serves the wire
// directly when no EDNS modification is needed (handler_bridge.go then skips
// packSafe for such messages).  When isExpired is true the caller should set
// qctx.EDE after calling.
func BuildPrePackedResponse(req *dns.Msg, entry *cache.Entry, isExpired bool) *dns.Msg {
	msg := buildPrePackedFromWire(req, entry.ResponseWire, entry.TTLOffsets, entry.Timestamp, entry.RemainingTTL(), isExpired, entry.Validated, entry.ADSuppressed)
	entry.ReleaseOffsets()
	return msg
}

// BuildPrePackedStrippedResponse is BuildPrePackedResponse over the entry's
// proof-stripped wire twin (RFC 4035 §4.3): same TTL/case/AD handling, the
// raw wire and its offsets are left untouched for the caller to release.
func BuildPrePackedStrippedResponse(req *dns.Msg, entry *cache.Entry, isExpired bool) *dns.Msg {
	msg := buildPrePackedFromWire(req, entry.NoDNSSECWire, entry.NoDNSSECOffsets, entry.Timestamp, entry.RemainingTTL(), isExpired, entry.Validated, entry.ADSuppressed)
	cache.ReleaseTTLOffsets(entry.NoDNSSECOffsets)
	entry.NoDNSSECOffsets = nil
	return msg
}

// buildPrePackedFromWire adjusts TTLs in a pre-packed response wire, restores
// the client's original question case, and returns a dns.Msg with Data
// already populated — the Response middleware serves the wire directly when
// no EDNS modification is needed (handler_bridge.go then skips packSafe for
// such messages).  The wire is per-Get memory (never shared or re-read after
// this call) — adjust TTLs in place instead of copying.  The caller owns the
// offsets' release (BuildPrePackedResponse hands back the entry's, the
// stripped variant its own clone).
func buildPrePackedFromWire(req *dns.Msg, wire []byte, offsets []uint16, timestamp int64, remainingTTL uint32, isExpired, validated, adSuppressed bool) *dns.Msg {
	// TTLOffsets index the bare message (they were scanned behind the
	// 2-byte Msg.Data prefix) — apply them through the body view.
	body := wire[dns.MsgPrefixSize:]

	// Apply TTL deduction.
	if isExpired {
		for _, off := range offsets {
			binary.BigEndian.PutUint32(body[off:], remainingTTL)
		}
	} else {
		elapsed := ttl.Elapsed(timestamp)
		if elapsed > 0 {
			for _, off := range offsets {
				oldTTL := int64(binary.BigEndian.Uint32(body[off:]))
				newTTL := uint32(max(oldTTL-elapsed, 0)) //nolint:gosec // G115: DNS TTL subtraction, protocol-bounded uint32
				binary.BigEndian.PutUint32(body[off:], newTTL)
			}
		}
	}

	// Echo the client's original 0x20 question case: the stored wire's
	// question was canonicalized at Set() time, and a response must copy the
	// question byte-for-byte (draft-vixie-dnsext-dns0x20-00 §5.2).  A case
	// flip never changes the wire length (RFC 4343 §3), so this is a
	// same-length in-place patch — TTL offsets above stay valid.
	patchQuestionCase(wire, req)

	msg := pool.DefaultMessage.Get()
	msg.Data = wire
	msg.Response = true
	msg.Authoritative = false
	msg.RecursionAvailable = true

	// The pre-packed wire is served verbatim, so the msg fields are never
	// Unpacked.  Sync the rcode from the wire header (byte 3, low nibble)
	// so code reading msg.Rcode — the stats journal groups by it — sees the
	// cached entry's real rcode (negative-cache NXDOMAIN → 3) instead of 0.
	// Extended EDNS rcodes (>= 16) do not occur in cached responses.
	msg.Rcode = uint16(wire[dns.MsgPrefixSize+3] & 0x0F) //nolint:gosec // G115: rcode < 16, wire format bounded

	// RFC 5155 §9.2 / RFC 4035 §3.2.3: AD-ineligible entries keep the bit
	// off across hits.
	if validated && !adSuppressed && ClientUnderstandsAD(req) {
		msg.AuthenticatedData = true
	}

	return msg
}

// UnpackPrePackedForModify unpacks a pre-packed response (Data populated by
// BuildPrePackedResponse) into its RR sections so middleware can modify it:
// patches in the client's message ID and RD bit (the cached wire carries the
// values from Set() time), filters DNSSEC proofs for DO=0 clients (RFC 3225
// §4.4) unless the QTYPE itself is a DNSSEC type, and clears Data so the
// response is re-packed on the way out. Returns the unpack error when the
// wire cannot be unpacked — Data is released and cleared first so the
// caller's error response is re-packed by the bridge instead of serving the
// unparseable wire verbatim; the caller serves SERVFAIL or skips its
// modification.
func UnpackPrePackedForModify(qctx *QueryContext) error {
	msg := qctx.Res
	// Unpack re-derives every header flag from the wire — the AD decision
	// made in buildFromPrePacked (RFC 6840 §5.8 gate) must survive it.
	ad := msg.AuthenticatedData
	if err := msg.Unpack(); err != nil {
		// The wire cannot be parsed — release it and clear Data (same
		// ownership transfer as the success path below) so the bridge
		// re-packs the struct fields: the client receives the caller's
		// SERVFAIL instead of the cached rcode, matching the stats
		// journal.
		pool.ReleaseWire(msg.Data)
		msg.Data = nil
		return err
	}
	msg.ID = qctx.Req.ID
	msg.RecursionDesired = qctx.Req.RecursionDesired
	// The stored wire's CD comes from the synthetic cache query — copy the
	// requester's CD like dnsutil.SetReply does on the miss path.
	msg.CheckingDisabled = qctx.Req.CheckingDisabled
	msg.AuthenticatedData = ad
	if !DNSSECIncluded(qctx) {
		msg.Answer = zdnsutil.ProcessRecords(msg.Answer, 0, false, false)
		msg.Ns = zdnsutil.ProcessRecords(msg.Ns, 0, false, false)
		msg.Extra = zdnsutil.ProcessRecords(msg.Extra, 0, false, false)
	}
	// The pre-packed wire is per-Get memory exclusively owned by this
	// message — return it to the wire pool instead of orphaning it to
	// the GC (clearing Data alone hides it from Message.Put's release).
	pool.ReleaseWire(msg.Data)
	msg.Data = nil
	return nil
}

// patchQuestionCase overwrites the question name bytes of a pre-packed
// response wire with the client's original case.  The cached wire stores the
// canonical (lowercased) qname from Set() — echoing it would strip the
// client's 0x20 randomization (draft-vixie-dnsext-dns0x20-00 §5.2: the
// response MUST copy the question bit for bit).
//
// The question section is the first name in the message (offset 12, never a
// compression pointer).  The client name (unpack output: FQDN, only '.' is
// escaped as \.) is walked in lockstep with the wire QNAME — label-length
// bytes are skipped — copying every byte: ASCII letters adopt the client's
// case, non-letters must byte-match the stored canonical (0x20 flips only
// letters, RFC 4343 §3, so they are identical otherwise).  Zero allocations:
// this runs on the cache-hit hot path whose direct-wire serve promises
// 0 B/op.  Any inconsistency (nil request, missing question, unparseable
// wire, name mismatch) aborts the patch and the canonical name is served.
func patchQuestionCase(wire []byte, req *dns.Msg) {
	if req == nil || len(req.Question) == 0 || len(wire) < dns.MsgPrefixSize+12 {
		return
	}
	// Walk the bare message behind Msg.Data's 2-byte length prefix.
	body := wire[dns.MsgPrefixSize:]
	nameEnd, ok := zdnsutil.SkipWireName(body, 12)
	if !ok {
		return
	}

	name := req.Question[0].Header().Name

	// Single pass with a stack backup: the QNAME is patched in place, so a
	// mismatch mid-walk would leave partially written bytes — snapshot the
	// QNAME and restore it on failure (rare) instead of walking twice.  A
	// wire-format name is at most 255 octets (RFC 1035 §2.3.4), so the
	// stack array always fits; a longer wire (impossible for a valid name)
	// simply skips the restore and is served as patched.
	var backup [255]byte
	qlen := nameEnd - 12
	if qlen <= len(backup) {
		copy(backup[:], body[12:nameEnd])
	}
	if !walkQuestionCase(body, name, nameEnd) && qlen <= len(backup) {
		copy(body[12:nameEnd], backup[:qlen])
	}
}

// walkQuestionCase walks name (unpack output: FQDN, only '.' is escaped as
// \.) in lockstep with the wire QNAME at offset 12 — label-length bytes are
// skipped — copying every byte: ASCII letters adopt the client's case,
// non-letter bytes must byte-match the stored canonical name (a mismatch
// means the names are not case variants).  Returns false when the name does
// not map onto the wire QNAME (length/label mismatch, non-FQDN, malformed
// escape); the caller restores its snapshot on failure.
//
// Zero allocations: this runs on the cache-hit hot path whose direct-wire
// serve promises 0 B/op.
func walkQuestionCase(wire []byte, name string, nameEnd int) bool {
	wi := 12 // QNAME starts at the header end (first label-length byte)
	for si := 0; si < len(name); {
		// At a label start the wire byte is the label length (or the
		// terminating 0x00 for the root — nothing to patch).
		if wi >= nameEnd || wire[wi] == 0 {
			return false
		}
		wi++ // skip the label length byte
		for si < len(name) && name[si] != '.' {
			c := name[si]
			si++
			if c == '\\' {
				// Escaped dot (\.) from unpack — a literal '.' inside the
				// label.  Note: miekg's Pack does not parse these escapes,
				// so a name with an escaped dot is stored with a WRONG wire
				// QNAME by Set() — the length check below then fails and the
				// canonical name is served (this branch is a correctness
				// defense, not a path real cache entries reach).
				if si >= len(name) || name[si] != '.' || wi >= nameEnd {
					return false
				}
				c = '.'
				si++
			}
			if wi >= nameEnd {
				return false
			}
			if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' {
				// ASCII letter: adopt the client's case.
				wire[wi] = c
			} else if wire[wi] != c {
				// Non-letter: must match the stored canonical name.
				return false
			}
			wi++
		}
		if si == len(name) {
			// Not an FQDN (unpack always produces one) — reject defensively.
			return false
		}
		si++ // consume the '.'
		// The wire byte after a label is the next label's length — or the
		// root's terminating 0x00, consumed here so the walk ends exactly
		// at nameEnd.
		if si == len(name) {
			if wi >= nameEnd || wire[wi] != 0 {
				return false
			}
			wi++
		}
	}
	return wi == nameEnd
}
