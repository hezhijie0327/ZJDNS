// The request side: GET parameters → dns.Msg, one pipeline round trip.

package jsonapi

import (
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"zjdns/edns"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/log"
	"zjdns/internal/pool"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnshttp"
	"codeberg.org/miekg/dns/dnsutil"
)

// jsonQuery is one parsed API request: Google Public DNS's parameter set
// (Cloudflare documents the name/type/do/cd subset).  Duplicate parameters
// keep the first value (url.Values.Get), as Google documents.
type jsonQuery struct {
	name   string
	qtype  uint16
	cd     bool
	do     bool
	ecs    *dns.SUBNET // edns_client_subnet (nil = none)
	binary bool        // ct=application/dns-message: the wire format instead of JSON
}

// serve handles one JSON API request (the router admits GETs only: the API
// is GET-only, Google: "All API calls are HTTP GET requests"): parse the
// parameters, resolve the query through the middleware chain, and hand the
// answer to the renderer.
func (s *Service) serve(w http.ResponseWriter, r *http.Request, f *familyState, clientName string) {
	q, err := parseRawQuery(r.URL.RawQuery)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	// Credential precedence, strongest first: the verified mTLS client
	// certificate (RFC 8446 §4.4.2 — armed by certificate.tls
	// client_ca_file on the hosting listener, inherited by every family
	// form including the standalone site), then the "{path}/{name}" path
	// form, then the "{name}.{domain}" SNI form.
	if dnsNames, cn := f.certIdentity(r); len(dnsNames) > 0 || cn != "" {
		if name := zdnsutil.ClientNameFromCert(dnsNames, cn, s.domain); name != "" {
			clientName = name
		}
	}
	if clientName == "" {
		clientName = zdnsutil.ClientNameFromSNI(f.serverName(r), s.domain)
	}
	clientIP := zdnsutil.ClientIPFromRequest(r.RemoteAddr, s.trustedProxies, r.Header)
	req := q.message()
	response := s.handler.ServeDNS(req, &edns.RequestMeta{ClientIP: clientIP, ClientName: clientName, IsSecure: true, Protocol: f.label})
	if response == req { //nolint:revive // identity guard: ServeDNS must never return the request
		response = nil
	}
	if response == nil {
		if log.IsDebug() {
			log.Debugf("%s: JSON API (%s) resolution failed", f.logPrefix, f.name)
		}
		writeError(w, http.StatusInternalServerError, "resolution failed")
		return
	}
	defer pool.DefaultMessage.Put(response)
	s.render(w, response, q, f)
}

// parseRawQuery reads the GET parameters in one scan over the raw query —
// the url.Values map build dominated the request's fixed cost.  Parameter
// semantics are unchanged: the first occurrence of a key wins, unknown
// parameters are ignored.
func parseRawQuery(rawQuery string) (*jsonQuery, error) {
	var name, typ, cd, do, ecs, ct string
	var seen [6]bool
	take := func(i int, v *string, val string) {
		if !seen[i] {
			seen[i] = true
			*v = val
		}
	}
	zdnsutil.RawQueryForEach(rawQuery, func(k, v string) {
		switch k {
		case "name":
			take(0, &name, v)
		case "type":
			take(1, &typ, v)
		case "cd":
			take(2, &cd, v)
		case "do":
			take(3, &do, v)
		case "edns_client_subnet":
			take(4, &ecs, v)
		case "ct":
			take(5, &ct, v)
		}
	})
	return buildQuery(name, typ, cd, do, ecs, ct)
}

// parseQuery reads the GET parameters from a parsed url.Values map (the
// pre-scan shape; parseRawQuery is the hot path).  Kept for callers and
// tests that hold a parsed map.
func parseQuery(values url.Values) (*jsonQuery, error) {
	return buildQuery(values.Get("name"), values.Get("type"), values.Get("cd"),
		values.Get("do"), values.Get("edns_client_subnet"), values.Get("ct"))
}

func buildQuery(name, typ, cd, do, ecs, ct string) (*jsonQuery, error) {
	if name == "" {
		return nil, errors.New(`missing "name" parameter`)
	}
	// Google: labels 1-63 bytes, the name up to 253 bytes, backslash-escaped
	// labels accepted — the fork's IsName is that syntax check (the chain's
	// Validation layer repeats it on the built query).  The FQDN form is
	// validated too: IsName's label loop breaks on a dot-less name, so a
	// >63-byte label passes undotted and only the dotted form carries the
	// label-length check the packer enforces (FuzzJSONAPIQueryParams seed).
	if !dnsutil.IsName(name) || !dnsutil.IsName(dnsutil.Fqdn(name)) {
		return nil, fmt.Errorf("invalid name %q", name)
	}
	qtype, err := parseType(typ)
	if err != nil {
		return nil, err
	}
	cdFlag, err := parseFlag("cd", cd)
	if err != nil {
		return nil, err
	}
	doFlag, err := parseFlag("do", do)
	if err != nil {
		return nil, err
	}
	var ecsOpt *dns.SUBNET
	if ecs != "" {
		if ecsOpt, err = parseECS(ecs); err != nil {
			return nil, err
		}
	}
	// ct selects the representation: the DNS wire format or JSON (the
	// explicit application/x-javascript and every other value — Google
	// ignores unknown content types).  random_padding is ignored by
	// definition; it exists to size the request.
	return &jsonQuery{
		name:   dnsutil.Fqdn(name),
		qtype:  qtype,
		cd:     cdFlag,
		do:     doFlag,
		ecs:    ecsOpt,
		binary: strings.EqualFold(mediaType(ct), dnshttp.MimeType),
	}, nil
}

// parseType reads the RR type as Google documents it: a number in
// [1, 65535] or a case-insensitive mnemonic ("A", "aaaa"); the default is A.
func parseType(v string) (uint16, error) {
	if v == "" {
		return dns.TypeA, nil
	}
	if n, err := strconv.ParseUint(v, 10, 16); err == nil {
		if n > 0 {
			return uint16(n), nil
		}
	} else if t, terr := dnsutil.StringToType(v); terr == nil && t > 0 {
		return t, nil
	}
	return 0, fmt.Errorf("invalid type %q: expected a number in [1, 65535] or a type name such as A or AAAA", v)
}

// parseFlag reads a boolean parameter the Cloudflare way: empty, 0, false,
// 1 or true; anything else is a client error.
func parseFlag(param, v string) (bool, error) {
	switch strings.ToLower(v) {
	case "", "0", "false":
		return false, nil
	case "1", "true":
		return true, nil
	}
	return false, fmt.Errorf("invalid %s flag %q: expected empty, 0, false, 1 or true", strings.ToUpper(param), v)
}

// parseECS reads edns_client_subnet — an IP address with a prefix length
// ("1.2.3.4/24", "2001:700:300::/48"; Google's privacy form is
// 0.0.0.0/0) — into the ECS option the pipeline then validates and clamps
// (RFC 7871 §7.1.1).  The address is masked to the prefix (§6).  A bare
// address without a prefix is accepted as the host route (/32, /128),
// matching dns.google's live behaviour; anything else is a 400.
func parseECS(v string) (*dns.SUBNET, error) {
	p, err := netip.ParsePrefix(v)
	if err != nil {
		addr, addrErr := netip.ParseAddr(v)
		if addrErr != nil {
			return nil, fmt.Errorf("invalid edns_client_subnet %q: expected an IP address with a prefix length, such as 1.2.3.4/24", v)
		}
		// Reject a zoned address BEFORE unmapping: Unmap silently strips
		// the zone off a v4-mapped literal ("::ffff:1.2.3.4%eth0"), so the
		// check sees none afterwards.  A zoned address names no network.
		if addr.Zone() != "" {
			return nil, fmt.Errorf("invalid edns_client_subnet %q: expected an IP address with a prefix length, such as 1.2.3.4/24", v)
		}
		// Unmap BEFORE picking the family: an IPv4-mapped literal is a v4
		// host route (/32) — PrefixFrom(v6, 128) over an unmapped v4 address
		// is invalid and would carry a garbage prefix length downstream.
		addr = addr.Unmap()
		if !addr.IsValid() {
			return nil, fmt.Errorf("invalid edns_client_subnet %q: expected an IP address with a prefix length, such as 1.2.3.4/24", v)
		}
		bits := 32
		if addr.Is6() {
			bits = 128
		}
		p = netip.PrefixFrom(addr, bits)
	} else if p.Addr().Is4In6() {
		// A v4-mapped literal WITH a prefix length names an ambiguous
		// network: the family derives from the unmapped address (IPv4), so
		// a v6-form length overruns it (::ffff:1.2.3.4/128 → a family-1
		// /128 option, invalid per RFC 7871 §6), and masking below /32
		// zeroes the embedded v4 octets (::ffff:1.2.3.4/24 → ::).  A bare
		// mapped address stays the unambiguous host route above.
		return nil, fmt.Errorf("invalid edns_client_subnet %q: expected an IP address with a prefix length, such as 1.2.3.4/24", v)
	}
	addr := p.Masked().Addr().Unmap()
	family := uint16(dnsutil.IPv6Family)
	if addr.Is4() {
		family = dnsutil.IPv4Family
	}
	return &dns.SUBNET{
		Family:  family,
		Netmask: uint8(p.Bits()), //nolint:gosec // G115: a prefix length is at most 128
		Address: addr,
	}, nil
}

// message builds the DNS query: one IN question with RD set (the API is
// recursive-only), CD and DO per the parameters, EDNS(0) advertised at the
// standard buffer size, and the client's ECS option.  The query carries the
// AD-understanding bit (RFC 6840 §5.7): the JSON document always reports AD
// — Google and Cloudflare do the same — while DNSSEC records still ride
// only with do=1 (the DO bit).
func (q *jsonQuery) message() *dns.Msg {
	req := new(dns.Msg)
	zdnsutil.SetQuestionAny(req, q.name, q.qtype)
	req.CheckingDisabled = q.cd
	req.AuthenticatedData = true
	req.UDPSize = pool.UDPBufferSize
	req.Security = q.do
	if q.ecs != nil {
		req.Pseudo = append(req.Pseudo, q.ecs)
	}
	return req
}
