package edns

import (
	"slices"

	"codeberg.org/miekg/dns"
)

// AlgoSignal carries the RFC 6975 algorithm-understanding options copied
// from a downstream client query (§4.2.2: a recursive resolver that does
// not validate MUST copy them onto its outgoing queries — they represent
// the wishes of the validating downstream resolver).
type AlgoSignal struct {
	DAU []byte // signing algorithms (§4.2.1 option 5)
	DHU []byte // DS hash algorithms (option 6)
	N3U []byte // NSEC3 hash algorithms (option 7)
}

// ParseAlgoSignal extracts the DAU/DHU/N3U options from a query's pseudo
// section; nil when the query carries none of them.  The struct is built
// lazily — declared up front it escapes and costs one heap allocation on
// every query, including the overwhelming majority that carry no such
// option (pinned by TestParseAlgoSignal_NoOptionsAllocFree).
func ParseAlgoSignal(msg *dns.Msg) *AlgoSignal {
	if msg == nil {
		return nil
	}
	var sig *AlgoSignal
	for _, o := range msg.Pseudo {
		switch v := o.(type) {
		case *dns.DAU:
			if sig == nil {
				sig = new(AlgoSignal)
			}
			sig.DAU = append(sig.DAU, v.AlgCode...)
		case *dns.DHU:
			if sig == nil {
				sig = new(AlgoSignal)
			}
			sig.DHU = append(sig.DHU, v.AlgCode...)
		case *dns.N3U:
			if sig == nil {
				sig = new(AlgoSignal)
			}
			sig.N3U = append(sig.N3U, v.AlgCode...)
		}
	}
	return sig
}

// AttachAlgoSignal copies the RFC 6975 options onto an outbound query.  A
// non-validating recursive resolver passes the downstream client's lists
// verbatim (§4.2.2 — they state what the validating stub understands, so
// adding to them would only make an authority pick a signature the stub
// cannot check); a validating one passes UnionAlgoSignal's result (§4.2.1).
func AttachAlgoSignal(msg *dns.Msg, sig *AlgoSignal) {
	if msg == nil || sig == nil {
		return
	}
	if len(sig.DAU) > 0 {
		msg.Pseudo = append(msg.Pseudo, &dns.DAU{AlgCode: sig.DAU})
	}
	if len(sig.DHU) > 0 {
		msg.Pseudo = append(msg.Pseudo, &dns.DHU{AlgCode: sig.DHU})
	}
	if len(sig.N3U) > 0 {
		msg.Pseudo = append(msg.Pseudo, &dns.N3U{AlgCode: sig.N3U})
	}
}

// UnionAlgoSignal returns the lists a validating recursive resolver MUST
// send for a resolution chain whose stub query set the options: the union of
// the validator's own understanding (own) and the stub's (RFC 6975 §4.2.1)
// — an authority that suppresses signatures for algorithms absent from the
// list would otherwise strip exactly the ones this resolver can verify.  A
// missing option stays missing: adding it unprompted is only a MAY, and
// authorities were observed dropping queries that carry the options.  A nil
// client signal stays nil for the same reason.
func UnionAlgoSignal(client, own *AlgoSignal) *AlgoSignal {
	if client == nil {
		return nil
	}
	union := &AlgoSignal{}
	if len(client.DAU) > 0 && own != nil {
		union.DAU = unionCodes(own.DAU, client.DAU)
	}
	if len(client.DHU) > 0 && own != nil {
		union.DHU = unionCodes(own.DHU, client.DHU)
	}
	if len(client.N3U) > 0 && own != nil {
		union.N3U = unionCodes(own.N3U, client.N3U)
	}
	return union
}

// unionCodes appends to own every client code it lacks, in order — the
// RFC 6975 §4.2.1 example shape (3, 5, 7) ∪ (7, 8) = (3, 5, 7, 8).  It
// returns the stub's list untouched when the validator has no list of its
// own for that option.
func unionCodes(own, client []byte) []byte {
	if len(own) == 0 {
		return client
	}
	out := make([]byte, 0, len(own)+len(client))
	out = append(out, own...)
	for _, c := range client {
		if !slices.Contains(out, c) {
			out = append(out, c)
		}
	}
	return out
}
