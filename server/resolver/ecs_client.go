package resolver

import "codeberg.org/miekg/dns"

// hasSUBNET reports whether the pseudo section carries an ECS SUBNET option.
func hasSUBNET(pseudo []dns.RR) bool {
	for _, rr := range pseudo {
		if _, ok := rr.(*dns.SUBNET); ok {
			return true
		}
	}
	return false
}

// removeSUBNET strips every ECS SUBNET option from the pseudo section in
// place (mirrors removeMQQUERY).
func removeSUBNET(pseudo []dns.RR) []dns.RR {
	out := pseudo[:0]
	for _, rr := range pseudo {
		if _, ok := rr.(*dns.SUBNET); ok {
			continue
		}
		out = append(out, rr)
	}
	return out
}
