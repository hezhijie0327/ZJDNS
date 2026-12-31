// The response side: the JSON document (Google's schema), the wire-format
// alternative (ct=application/dns-message), and the HTTP headers.

package jsonapi

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"zjdns/config"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/ede"
	"zjdns/internal/log"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnshttp"
)

// jsonQuestion is one Question section entry.
type jsonQuestion struct {
	Name string `json:"name"`
	Type uint16 `json:"type"`
}

// jsonRecord is one Answer / Authority / Additional entry: the owner (FQDN
// with trailing dot), the numeric type, the TTL, and the RDATA in
// presentation format — "text for standardized record types" (Cloudflare);
// a TXT keeps its quotes (Google).
type jsonRecord struct {
	Name string `json:"name"`
	Type uint16 `json:"type"`
	TTL  uint32 `json:"TTL"`
	Data string `json:"data"`
}

// jsonMessage is the response document; the field order is Google's.  An
// empty section is omitted (Google's failure example carries no Answer).
type jsonMessage struct {
	Status     int            `json:"Status"` // NOERROR - Standard DNS response code (32 bit integer).
	TC         bool           `json:"TC"`     // Whether the response is truncated
	RD         bool           `json:"RD"`     // Always true: the API is recursive-only
	RA         bool           `json:"RA"`     // Whether recursion is available
	AD         bool           `json:"AD"`     // Whether all response data was validated with DNSSEC
	CD         bool           `json:"CD"`     // Whether the client asked to disable DNSSEC validation
	Question   []jsonQuestion `json:"Question"`
	Answer     []jsonRecord   `json:"Answer,omitzero"`
	Authority  []jsonRecord   `json:"Authority,omitzero"`
	Additional []jsonRecord   `json:"Additional,omitzero"`
	Comment    string         `json:"Comment,omitzero"`            // the EDE options (RFC 8914): Cloudflare's "list of EDE messages", Google's diagnostic string
	ECS        string         `json:"edns_client_subnet,omitzero"` // IP address / scope prefix-length (RFC 7871 §7.3)
}

// render writes response in the form q asked for.  A DNS failure stays
// inside a 200 body (Status 2/3 — Google and Cloudflare alike); only an
// HTTP-level problem is an HTTP error.
func (s *Service) render(w http.ResponseWriter, response *dns.Msg, q *jsonQuery, f *familyState) {
	h := w.Header()
	h.Set("Access-Control-Allow-Origin", "*")
	if q.binary {
		writeWire(w, response, f)
		return
	}
	doc, err := document(response, q)
	if err != nil {
		if log.IsDebug() {
			log.Debugf("%s: JSON API (%s) response parse failed: %v", f.logPrefix, f.name, err)
		}
		writeError(w, http.StatusInternalServerError, "response parse failed")
		return
	}
	body, err := json.Marshal(doc)
	if err != nil {
		if log.IsDebug() {
			log.Debugf("%s: JSON API (%s) document encode failed: %v", f.logPrefix, f.name, err)
		}
		writeError(w, http.StatusInternalServerError, "response encode failed")
		return
	}
	h.Set("Content-Type", config.MimeTypeDNSJSON)
	// RFC 8484 §5.1 for the JSON form: the smallest Answer TTL (SOA MINIMUM
	// for negatives) — the DoH handlers' rule.
	h.Set("Cache-Control", cacheControl(response))
	//nolint:gosec // G705: JSON API payload, not user-facing HTML
	_, _ = w.Write(body)
}

// document renders response as the JSON document.  RD and CD describe the
// request the API made (RD is always set; CD is the cd parameter); the rest
// is the response's.
func document(response *dns.Msg, q *jsonQuery) (*jsonMessage, error) {
	ad := response.AuthenticatedData
	if err := ensureParsed(response); err != nil {
		return nil, err
	}
	// Unpack re-derives AD from the wire — the pre-packed path's RFC 6840
	// §5.8 gate (AD only for a client that understands it) lives in the field.
	response.AuthenticatedData = ad
	doc := &jsonMessage{
		Status:   int(response.Rcode),
		TC:       response.Truncated,
		RD:       true,
		RA:       response.RecursionAvailable,
		AD:       ad,
		CD:       q.cd,
		Question: []jsonQuestion{{Name: q.name, Type: q.qtype}},
	}
	if len(response.Question) > 0 {
		doc.Question = questions(response.Question)
	}
	doc.Answer = records(response.Answer)
	doc.Authority = records(response.Ns)
	doc.Additional = records(response.Extra)
	doc.Comment = comments(response.Pseudo)
	// RFC 7871 §7.3: the document renders edns_client_subnet only when the
	// query carried one — a response option without a query option has no
	// §7.3.2 scope echo to report.
	if q.ecs != nil {
		doc.ECS = clientSubnet(response.Pseudo)
	}
	return doc, nil
}

// ensureParsed unpacks a pre-packed response — a cache hit served as its
// stored wire (Data set, sections unparsed: handler.BuildPrePackedResponse)
// so the sections can be rendered.  A message built from fields or packed by
// the bridge already carries them and is left untouched.
func ensureParsed(response *dns.Msg) error {
	if len(response.Data) == 0 || len(response.Question) > 0 {
		return nil
	}
	response.Options = 0
	return response.Unpack()
}

// questions renders the Question section.
func questions(rrs []dns.RR) []jsonQuestion {
	out := make([]jsonQuestion, 0, len(rrs))
	for _, rr := range rrs {
		if rr == nil {
			continue
		}
		out = append(out, jsonQuestion{Name: rr.Header().Name, Type: dns.RRToType(rr)})
	}
	return out
}

// records renders one RR section; nil RRs (a malformed slot) are skipped.
func records(rrs []dns.RR) []jsonRecord {
	if len(rrs) == 0 {
		return nil
	}
	out := make([]jsonRecord, 0, len(rrs))
	for _, rr := range rrs {
		if rr == nil {
			continue
		}
		out = append(out, jsonRecord{Name: rr.Header().Name, Type: dns.RRToType(rr), TTL: rr.Header().TTL, Data: rdata(rr)})
	}
	return out
}

// rdata renders rr's RDATA in presentation format: the RR's String() minus
// its "name\tTTL\tclass\ttype\t" header — the fork composes every known type
// that way, and an RFC 3597 generic carries the same prefix.  Owner names
// carry no raw tab on the wire presentation (a tab is written only as a
// field separator), so the fourth tab ends the header.
func rdata(rr dns.RR) string {
	s := rr.String()
	for range 4 {
		i := strings.IndexByte(s, '\t')
		if i < 0 {
			return s
		}
		s = s[i+1:]
	}
	return s
}

// comments renders the EDE options (RFC 8914) as the Comment field: one
// "code text[: extra]" per option, "; "-joined.  A registered code with no
// per-query ExtraText falls back to the internal/ede registry description
// (the centrally managed copy) — an API client gets the code's meaning
// without a code-table lookup, Cloudflare's documented pattern.
func comments(pseudo []dns.RR) string {
	var sb strings.Builder
	for _, rr := range pseudo {
		opt, ok := rr.(*dns.EDE)
		if !ok {
			continue
		}
		if sb.Len() > 0 {
			sb.WriteString("; ")
		}
		if text, ok := dns.ExtendedErrorToString[opt.InfoCode]; ok {
			sb.WriteString(text)
		} else {
			sb.WriteString("EDE ")
			sb.WriteString(strconv.Itoa(int(opt.InfoCode)))
		}
		switch {
		case opt.ExtraText != "":
			sb.WriteString(": ")
			sb.WriteString(opt.ExtraText)
		case ede.Desc(opt.InfoCode) != "":
			sb.WriteString(": ")
			sb.WriteString(ede.Desc(opt.InfoCode))
		}
	}
	return sb.String()
}

// clientSubnet renders the response's ECS option as Google's top-level
// edns_client_subnet field — "IP address / scope prefix-length".  RFC 7871
// §7.3: a response carries ECS only when the query did.
func clientSubnet(pseudo []dns.RR) string {
	for _, rr := range pseudo {
		sn, ok := rr.(*dns.SUBNET)
		if !ok || !sn.Address.IsValid() {
			continue
		}
		return sn.Address.Unmap().String() + "/" + strconv.Itoa(int(sn.Scope))
	}
	return ""
}

// cacheControl is the DoH GET rule (RFC 8484 §5.1 via dnsutil.DOHCacheControl),
// kept private when the answer is scoped to a client subnet: RFC 7871 §7.3
// lets a cache reuse it inside the scope only, and an HTTP cache cannot
// tell who asks.
func cacheControl(response *dns.Msg) string {
	cc := zdnsutil.DOHCacheControl(response)
	for _, rr := range response.Pseudo {
		if sn, ok := rr.(*dns.SUBNET); ok && sn.Scope > 0 {
			return "private, " + cc
		}
	}
	return cc
}

// writeWire serves ct=application/dns-message: the bare DNS message with
// the DoH GET path's body and headers.
func writeWire(w http.ResponseWriter, response *dns.Msg, f *familyState) {
	// Pre-packed cache-hit wires are served verbatim — Pack would
	// re-serialize the nil RR sections into a header-only wire.
	if len(response.Data) == 0 {
		if err := response.Pack(); err != nil {
			if log.IsDebug() {
				log.Debugf("%s: JSON API (%s) pack failed: %v", f.logPrefix, f.name, err)
			}
			writeError(w, http.StatusInternalServerError, "pack error")
			return
		}
	}
	h := w.Header()
	h.Set("Content-Type", dnshttp.MimeType)
	// The same RFC 8484 §5.1 rule as the JSON form, private, prefix
	// included (RFC 7871 §7.3) — cacheControl owns it for both forms.
	h.Set("Cache-Control", cacheControl(response))
	// RFC 8484 body = bare DNS message — strip Msg.Data's length prefix.
	_, _ = w.Write(response.Data[dns.MsgPrefixSize:]) //nolint:gosec // G705: DNS wire format, not user-facing HTML
}

// writeError answers an API-level failure: Cloudflare's {"error": ...} body
// under the JSON media type, CORS-enabled like every API response and
// never cached.
func writeError(w http.ResponseWriter, status int, msg string) {
	body, _ := json.Marshal(struct {
		Error string `json:"error"`
	}{msg})
	h := w.Header()
	h.Set("Content-Type", config.MimeTypeDNSJSON)
	h.Set("Access-Control-Allow-Origin", "*")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(body) //nolint:gosec // G705: JSON API payload, not user-facing HTML
}
