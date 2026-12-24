package edns

import (
	"encoding/binary"
	"encoding/hex"
	"math/rand/v2"
	"zjdns/config"

	"codeberg.org/miekg/dns"
)

const paddingHeaderSize = 4

// HasPaddingOption checks whether the client's EDNS(0) request includes a
// padding option. If the client sent EDNS without padding, it explicitly opted
// out (dig +nopadding / +noalignment). If the client sent no EDNS at all, we
// default to padding for privacy.
func HasPaddingOption(req *dns.Msg) bool {
	if req == nil {
		return false
	}
	// EDNS presence is UDPSize != 0 — in this fork Msg.Pseudo holds only the
	// EDNS0 options, while the OPT record itself is merged into the header
	// fields on Unpack. An OPT record with an empty option list is an
	// explicit opt-out (dig +nopadding / +noalignment) and must NOT be
	// treated as a legacy no-EDNS client.
	hasEDNS := req.UDPSize != 0
	for _, o := range req.Pseudo {
		if _, ok := o.(*dns.PADDING); ok {
			return true
		}
	}
	// No EDNS: legacy client, pad by default. EDNS without a PADDING option
	// is an explicit opt-out.
	return !hasEDNS
}

// PadResponse attaches the response PADDING option for a short-circuit
// response that must carry an OPT outside the ApplyToMessage pipeline.  It
// is the finalize path's rule (addPadding): on a secure transport with the
// client opted in, the message is block-aligned to the RFC 8467 §4.1
// response block size; any other combination adds nothing — RFC 7830 §6
// forbids the option on an unencrypted transport and §4 ties the MUST to a
// query that carried it.  Returns the padding byte count.
func PadResponse(msg *dns.Msg, isSecure, clientWantsPadding bool) int {
	return addPadding(msg, isSecure, config.DefaultPaddingResponseBlockSize, clientWantsPadding)
}

// PadQuery attaches a query-side PADDING option aligned to the RFC 8467
// §4.1 request block.  DoQ rides this unconditionally: RFC 9250 §5.4 makes
// EDNS(0) padding a MUST for DoQ queries when QUIC packet-level padding is
// not used — this client configures none.  The transport must be encrypted
// (RFC 7830 §6 forbids the option on an unencrypted one).
func PadQuery(msg *dns.Msg) int {
	return addPadding(msg, true, config.DefaultPaddingRequestBlockSize, true)
}

func addPadding(msg *dns.Msg, isSecureConnection bool, blockSize int, clientWantsPadding bool) int {
	if !isSecureConnection || !clientWantsPadding {
		return 0
	}

	// A re-pad on the same Msg (the optionless retry path re-runs the query
	// build) still carries the previous attempt's PADDING — strip it first
	// so the wire is measured and padded clean, never with a second option.
	for i, o := range msg.Pseudo {
		if _, ok := o.(*dns.PADDING); ok {
			msg.Pseudo = append(msg.Pseudo[:i], msg.Pseudo[i+1:]...)
			break
		}
	}

	// Pack first to get the real compressed wire size — msg.Len()
	// returns uncompressed size which overestimates by 100+ bytes
	// when name compression is active, causing padding to fall short
	// of the target block size.
	if err := msg.Pack(); err != nil {
		// A failed pack leaves msg.Data nil/stale — do not size padding
		// against incorrect data on a privacy-sensitive path.
		return 0
	}
	currentSize := len(msg.Data) - dns.MsgPrefixSize
	targetSize := ((currentSize + blockSize - 1) / blockSize) * blockSize
	paddingDataSize := targetSize - currentSize - paddingHeaderSize
	if paddingDataSize < 0 {
		// The negative edges — the block-aligned wire (targetSize overshoots
		// by the 4-byte option header → −4) and the 1-3 byte pre-boundary
		// offsets (−1..−3): RFC 8467 §4.1 sizes the target as a multiple of
		// wire+4, so the option must push the message to the NEXT multiple —
		// one block minus the overshoot.  RFC 9250 §5.4 makes the option a
		// MUST on every DoQ query (it is also what triggers the remote's
		// response padding, RFC 8467 §4.1(2)).
		paddingDataSize += blockSize
	}
	// An empty PADDING option (4-byte header, zero data) is exactly what is
	// needed to land on the block boundary — the == 0 case keeps it.
	paddingBytes := make([]byte, paddingDataSize)
	// 4 bytes per rand.Uint32() call — the global ChaCha8 RNG is
	// concurrency-safe (locked), and math/rand/v2 has no package-level
	// Read.  Per-byte extraction would quadruple the lock traffic.
	for i := 0; i+4 <= len(paddingBytes); i += 4 {
		binary.BigEndian.PutUint32(paddingBytes[i:], rand.Uint32()) //nolint:gosec // math/rand acceptable for padding — non-crypto use
	}
	for i := len(paddingBytes) &^ 3; i < len(paddingBytes); i++ {
		paddingBytes[i] = byte(rand.Uint32()) //nolint:gosec // math/rand acceptable for padding — non-crypto use
	}
	msg.Pseudo = append(msg.Pseudo, &dns.PADDING{
		Padding: hex.EncodeToString(paddingBytes),
	})
	// Repack so msg.Data includes the PADDING option — handler_bridge.go serves
	// this wire directly (skipping its own packSafe), so the sizing pack
	// above is the only one.
	if err := msg.Pack(); err != nil {
		// Drop the padding so the next pack yields a valid wire —
		// returning with the option still attached would leave msg.Data
		// stale and handler_bridge.go would serve the old unpadded pack.
		msg.Pseudo = msg.Pseudo[:len(msg.Pseudo)-1]
		return 0
	}
	return paddingDataSize
}
