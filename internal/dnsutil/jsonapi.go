// Client side of the DNS-over-HTTPS JSON API (/resolve): the request
// builder, the HTTP envelope check and the document decoder shared by every
// JSON upstream line — the eTLS https client (json), HTTP/3 (json3) and
// HTTP-over-TLCP (json-tlcp).  Same sharing shape as ExecuteDoHRequest.

package dnsutil

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// jsonAPIDoc is the JSON API's response document — the fields the client
// reads, the rest ignored.
type jsonAPIDoc struct {
	Status     int             `json:"Status"`
	TC         bool            `json:"TC"`
	RD         bool            `json:"RD"`
	RA         bool            `json:"RA"`
	AD         bool            `json:"AD"`
	CD         bool            `json:"CD"`
	Question   []jsonAPIItem   `json:"Question"`
	Answer     []jsonAPIRecord `json:"Answer"`
	Authority  []jsonAPIRecord `json:"Authority"`
	Additional []jsonAPIRecord `json:"Additional"`
}

// jsonAPIItem is one Question entry: the name and the numeric type.
type jsonAPIItem struct {
	Name string `json:"name"`
	Type uint16 `json:"type"`
}

// jsonAPIRecord is one Answer / Authority / Additional entry: the owner,
// the numeric type, the TTL and the RDATA in presentation format.
type jsonAPIRecord struct {
	Name string `json:"name"`
	Type uint16 `json:"type"`
	TTL  uint32 `json:"TTL"`
	Data string `json:"data"`
}

// jsonAPIMaxResponse bounds the JSON response body: the wire ceiling
// (dns.MaxMsgSize) with room for the JSON envelope.
const jsonAPIMaxResponse = 2 * dns.MaxMsgSize

// ExecuteJSONAPIRequest builds the Cloudflare-style GET (Accept:
// application/dns-json, on whatever path the upstream URL carries),
// enforces the HTTP envelope (200, plus a JSON media type when the header
// is present), and decodes the document into the response message.  The
// method parameter lets the
// HTTP/3 line ride 0-RTT (http3.MethodGet0RTT) while the h2/h1.1 and TLCP
// lines pass http.MethodGet; mediaType is the API's media type
// (config.MimeTypeDNSJSON — dnsutil cannot import config, which already
// imports dnsutil, so the caller injects the vocabulary).  A DNS failure
// (Status 2/3) is a valid response, not an error.
func ExecuteJSONAPIRequest(ctx context.Context, msg *dns.Msg, base *url.URL, client *http.Client, method, mediaType string) (*dns.Msg, error) {
	q := *base // shallow copy — caller's URL must not be mutated
	q.RawQuery = jsonAPIQuery(msg).Encode()
	// Built literally like ExecuteDoHRequest: no re-parse of the URL string.
	httpReq := &http.Request{
		Method:     method,
		URL:        &q,
		Proto:      "HTTP/1.1",
		ProtoMajor: 1,
		Header:     make(http.Header, 2),
		Body:       http.NoBody,
	}
	httpReq = httpReq.WithContext(ctx)
	httpReq.Header.Set("Accept", mediaType)
	httpReq.Header.Set("User-Agent", "")

	httpResp, err := client.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("do request: %w", err)
	}
	defer func() { _ = httpResp.Body.Close() }()

	if httpResp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP status: %d", httpResp.StatusCode)
	}
	if ct := httpResp.Header.Get("Content-Type"); ct != "" && !jsonAPIMediaType(ct, mediaType) {
		return nil, fmt.Errorf("unexpected content type: %q", ct)
	}
	body, err := io.ReadAll(io.LimitReader(httpResp.Body, jsonAPIMaxResponse))
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	var doc jsonAPIDoc
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("parse response: %w", err)
	}
	resp, err := doc.message(msg)
	if err != nil {
		return nil, err
	}
	// RFC 8484 §5.1 analogue: an answer cached upstream and served with Age
	// has its TTLs reduced by it.  ParseUint's 32-bit bound keeps the uint32
	// conversion lossless — an out-of-range value is a malformed header,
	// ignored (TTLs untouched), never silently truncated.
	if ageStr := httpResp.Header.Get("Age"); ageStr != "" {
		if age, err := strconv.ParseUint(ageStr, 10, 32); err == nil && age > 0 {
			age32 := uint32(age)
			for _, section := range [][]dns.RR{resp.Answer, resp.Ns, resp.Extra} {
				for _, rr := range section {
					if rr == nil {
						continue
					}
					if rr.Header().TTL > age32 {
						rr.Header().TTL -= age32
					} else {
						rr.Header().TTL = 0
					}
				}
			}
		}
	}
	return resp, nil
}

// jsonAPIQuery builds the GET parameters from the outbound query: the name
// and the numeric type, cd / do only when set, and edns_client_subnet from
// the query's ECS option (the EDNS layer's outbound ECS, already clamped).
func jsonAPIQuery(msg *dns.Msg) url.Values {
	v := url.Values{}
	if len(msg.Question) > 0 {
		q := msg.Question[0]
		v.Set("name", q.Header().Name)
		v.Set("type", strconv.Itoa(int(dns.RRToType(q))))
	}
	if msg.CheckingDisabled {
		v.Set("cd", "1")
	}
	if msg.Security {
		v.Set("do", "1")
	}
	for _, rr := range msg.Pseudo {
		if sn, ok := rr.(*dns.SUBNET); ok && sn.Netmask > 0 && sn.Address.IsValid() {
			v.Set("edns_client_subnet", sn.Address.Unmap().String()+"/"+strconv.Itoa(int(sn.Netmask)))
			break
		}
	}
	return v
}

// jsonAPIMediaType accepts the JSON API's media type and plain JSON —
// case-insensitive, parameters tolerated (RFC 9110 §8.3.1).
func jsonAPIMediaType(ct, mediaType string) bool {
	mt, _, _ := strings.Cut(ct, ";")
	mt = strings.TrimSpace(mt)
	return strings.EqualFold(mt, mediaType) || strings.EqualFold(mt, "application/json")
}

// message decodes the document into a response message for req.
func (d *jsonAPIDoc) message(req *dns.Msg) (*dns.Msg, error) {
	if d.Status < 0 || d.Status > 0xfff {
		return nil, fmt.Errorf("bad status %d", d.Status)
	}
	resp := new(dns.Msg)
	resp.ID = req.ID
	resp.Response = true
	resp.Opcode = dns.OpcodeQuery
	resp.RecursionDesired = true
	resp.RecursionAvailable = d.RA
	resp.AuthenticatedData = d.AD
	resp.CheckingDisabled = d.CD
	resp.Truncated = d.TC
	resp.Rcode = uint16(d.Status) //nolint:gosec // G115: bounded 0..0xfff above
	if len(d.Question) > 0 {
		for _, q := range d.Question {
			// Cloudflare renders names without the trailing dot; the
			// response question must be the FQDN the boundary check
			// compares against the query.
			// The echo is presentation text: decode the RFC 1035 escapes
			// like the record path does (the fork's names carry raw
			// octets), then validate — a name the fork cannot pack (a
			// leading dot or an empty label: FuzzJSONAPIDocument's `.0`
			// seed) must fall through to the caller's own question, never
			// ride into the response and fail it at the pack.
			name := unescapeName(dnsutil.Fqdn(q.Name))
			if !dnsutil.IsName(name) {
				continue
			}
			if rr := questionRR(name, q.Type); rr != nil {
				resp.Question = append(resp.Question, rr)
			}
		}
	}
	if len(resp.Question) == 0 && len(req.Question) > 0 {
		// Rebuild — a slice copy would still alias the caller's question
		// RRs, and a downstream mutation of the response would rewrite the
		// caller's query message.
		resp.Question = make([]dns.RR, 0, len(req.Question))
		for _, rr := range req.Question {
			if rr == nil {
				continue
			}
			h := rr.Header()
			if q := questionRR(h.Name, dns.RRToType(rr)); q != nil {
				q.Header().Class = h.Class
				resp.Question = append(resp.Question, q)
			}
		}
	}
	var err error
	if resp.Answer, err = jsonAPIRecords(d.Answer); err != nil {
		return nil, err
	}
	if resp.Ns, err = jsonAPIRecords(d.Authority); err != nil {
		return nil, err
	}
	if resp.Extra, err = jsonAPIRecords(d.Additional); err != nil {
		return nil, err
	}
	return resp, nil
}

// questionRR builds one Question entry's RR — the fork's question
// representation, with RFC 3597 for a type it has no Go type for.
func questionRR(name string, qtype uint16) dns.RR {
	if name == "" || qtype == 0 {
		return nil
	}
	if newFn, ok := dns.TypeToRR[qtype]; ok {
		rr := newFn()
		rr.Header().Name = name
		rr.Header().Class = dns.ClassINET
		return rr
	}
	return &dns.RFC3597{Hdr: dns.Header{Name: name, Class: dns.ClassINET}, RRType: qtype}
}

// jsonAPIRecords turns the document's presentation-format entries back into
// RRs.
func jsonAPIRecords(items []jsonAPIRecord) ([]dns.RR, error) {
	if len(items) == 0 {
		return nil, nil
	}
	out := make([]dns.RR, 0, len(items))
	for _, it := range items {
		rr, err := jsonAPIRR(it)
		if err != nil {
			return nil, err
		}
		out = append(out, rr)
	}
	return out, nil
}

// jsonAPIRR parses one record entry: a zone-file line — "name TTL IN TYPE
// data" — through the fork's own RR parser (dns.New), so every type the
// server can render round-trips, RFC 3597 generics included.  The
// presentation escapes are decoded first: the fork's names carry raw octets
// and its parser keeps `\DDD` literally (a real-provider NSEC renders its
// next-domain as `\000.<name>` — packed as the four characters, the NSEC
// would not verify).  The data is normalized too: Google renders RRSIG's
// TypeCovered lowercase ("a 13 2 …") and the fork's type tables are
// uppercase.
func jsonAPIRR(it jsonAPIRecord) (dns.RR, error) {
	if it.Type == 0 {
		return nil, errors.New("record missing type")
	}
	name := unescapeName(it.Name)
	if name == "" {
		// Cloudflare renders the root owner as "" (Google uses ".").
		name = "."
	}
	if (it.Type == dns.TypeTXT || it.Type == dns.TypeSPF) && (it.Data == "" || it.Data[0] != '"') {
		// Google's JSON renders TXT data as raw text (Cloudflare wraps
		// presentation quotes around it): one raw text is one
		// character-string — a zone-line parse would split on spaces into
		// separate strings and change the wire bytes (breaking the RRSIG).
		return rawTextRR(it, name), nil
	}
	typeName := dnsutil.TypeToString(it.Type)
	line := name + "\t" + strconv.FormatUint(uint64(it.TTL), 10) + "\tIN\t" + typeName + "\t" + normalizeJSONData(it.Type, it.Data)
	rr, err := dns.New(line)
	if err != nil {
		return nil, fmt.Errorf("parse %s %s: %w", it.Name, typeName, err)
	}
	return rr, nil
}

// rawTextRR builds a TXT/SPF RR carrying the provider's raw text as one
// character-string.
func rawTextRR(it jsonAPIRecord, name string) dns.RR {
	hdr := dns.Header{Name: name, Class: dns.ClassINET, TTL: it.TTL}
	if it.Type == dns.TypeSPF {
		rr := &dns.SPF{}
		rr.Hdr = hdr
		rr.Txt = []string{it.Data}
		return rr
	}
	rr := &dns.TXT{Hdr: hdr}
	rr.Txt = []string{it.Data}
	return rr
}

// unescapeName decodes RFC 1035 presentation escapes (\DDD and \X) to raw
// octets — the form the fork's names hold.
func unescapeName(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != '\\' || i+1 >= len(s) {
			b.WriteByte(c)
			continue
		}
		if i+3 < len(s) && isDigit(s[i+1]) && isDigit(s[i+2]) && isDigit(s[i+3]) {
			b.WriteByte((s[i+1]-'0')*100 + (s[i+2]-'0')*10 + (s[i+3] - '0'))
			i += 3
			continue
		}
		b.WriteByte(s[i+1])
		i++
	}
	return b.String()
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// normalizeJSONData uppercases the type mnemonics a JSON API may render in
// lowercase — real-provider finding: Google answers RRSIG's TypeCovered as
// "a"/"aaaa"/"nsec" (NSEC's bitmap it renders uppercase) — and decodes an
// NSEC next-domain name's presentation escapes.  Only the fixed
// type-mnemonic positions are touched (RRSIG's first token; the bitmap
// tokens after NSEC's next-domain name, NSEC3's five fixed fields and
// CSYNC's serial + flags), and only when a token spells a type mnemonic —
// salts, signatures and quoted text are never rewritten.
func normalizeJSONData(rrtype uint16, data string) string {
	switch rrtype {
	case dns.TypeRRSIG:
		fields := strings.Fields(data)
		if len(fields) == 0 {
			return data
		}
		fields[0] = strings.ToUpper(fields[0])
		return strings.Join(fields, " ")
	case dns.TypeNSEC:
		fields := strings.Fields(data)
		if len(fields) == 0 {
			return data
		}
		fields[0] = unescapeName(fields[0])
		return uppercaseTypeFields(fields, 1)
	case dns.TypeNSEC3:
		return uppercaseTypeTokens(data, 5)
	case dns.TypeCSYNC:
		return uppercaseTypeTokens(data, 2)
	}
	return data
}

// uppercaseTypeTokens uppercases the tokens after the first skip that spell
// a type mnemonic (a known type name, or TYPE####).
func uppercaseTypeTokens(data string, skip int) string {
	return uppercaseTypeFields(strings.Fields(data), skip)
}

// uppercaseTypeFields uppercases fields[skip:] where a field spells a type
// mnemonic and rejoins them space-separated.
func uppercaseTypeFields(fields []string, skip int) string {
	for i := skip; i < len(fields); i++ {
		up := strings.ToUpper(fields[i])
		if _, ok := dns.StringToType[up]; ok || isGenericTypeName(up) {
			fields[i] = up
		}
	}
	return strings.Join(fields, " ")
}

// isGenericTypeName reports whether an upper-cased token is the RFC 3597
// mnemonic TYPE#### (nonzero ####).
func isGenericTypeName(s string) bool {
	rest, ok := strings.CutPrefix(s, "TYPE")
	if !ok || rest == "" {
		return false
	}
	n, err := strconv.ParseUint(rest, 10, 16)
	return err == nil && n > 0
}
