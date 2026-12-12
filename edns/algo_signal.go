package edns

import "codeberg.org/miekg/dns"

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

// AttachAlgoSignal copies the downstream client's RFC 6975 options onto an
// outbound query (§4.2.2).  A validating recursive resolver (§4.2.1) may
// advertise its own list instead — ZJDNS deliberately never does: the
// advertisement is only a MAY, and authorities were observed in the wild
// silently dropping queries that carry the options together with unknown
// EDNS options.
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
