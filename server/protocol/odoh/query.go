// The oDoH target role: decrypt the sealed query, resolve it through the
// DNS pipeline, and encrypt the answer under the query's HPKE context.

package odoh

import (
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"zjdns/config"
	"zjdns/edns"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/log"
	"zjdns/internal/odoh"
	"zjdns/internal/pool"

	"codeberg.org/miekg/dns"
)

// serveTargetQuery handles an oDoH target exchange: validate the HTTP
// envelope (RFC 9230 §4.1), decrypt the query under the service's key ring,
// resolve it through the middleware chain, and encrypt the answer under the
// query's HPKE context (§8).  DNS failures (SERVFAIL etc.) stay inside the
// encrypted 2xx body, mirroring DoH.  ring is the decryptable key ring the
// dispatcher resolved once for this request.
func (s *Service) serveTargetQuery(w http.ResponseWriter, r *http.Request, f *familyState, ring *odoh.KeyRing) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "only POST is allowed", http.StatusMethodNotAllowed)
		return
	}
	// RFC 9230 §4.1: the target validates the oDoH media type strictly —
	// case and parameters tolerated, suffix extensions rejected.
	if ct := r.Header.Get("Content-Type"); !odoh.IsMediaType(ct, config.MimeTypeODOH) {
		http.Error(w, "only contentType oblivious-dns-message allowed", http.StatusUnsupportedMediaType)
		return
	}

	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, config.DefaultDOHMaxRequestSize))
	if err != nil {
		http.Error(w, "query body too large", http.StatusRequestEntityTooLarge)
		return
	}
	msg, err := odoh.ParseMessage(raw)
	if err != nil {
		http.Error(w, "error while parsing oblivious query", http.StatusBadRequest)
		return
	}
	plain, replyCtx, err := odoh.OpenQuery(msg, ring)
	if errors.Is(err, odoh.ErrUnknownKeyID) {
		// RFC 9230 §8 step 1: unknown key_id is an authorization failure.
		http.Error(w, "unknown key id", http.StatusUnauthorized)
		return
	}
	if err != nil {
		if log.IsDebug() {
			log.Debugf("TLS: oDoH decrypt failed from %s: %v", r.RemoteAddr, err)
		}
		http.Error(w, "error while decrypting oblivious query", http.StatusBadRequest)
		return
	}
	// The fork-style Msg.Data carries the 2-byte length prefix — rebuild it
	// around the bare oDoH plaintext before Unpack (same convention as the
	// TCP frame path).
	req := new(dns.Msg)
	req.Data = make([]byte, 0, dns.MsgPrefixSize+len(plain.DNSMessage))
	req.Data = binary.BigEndian.AppendUint16(req.Data, uint16(len(plain.DNSMessage))) //nolint:gosec // G115: RFC 9230 plaintext length is uint16-bounded
	req.Data = append(req.Data, plain.DNSMessage...)
	if err := req.Unpack(); err != nil {
		http.Error(w, "unpacking oblivious query failed", http.StatusBadRequest)
		return
	}
	if len(req.Question) == 0 {
		http.Error(w, "no question in query", http.StatusBadRequest)
		return
	}

	clientIP := zdnsutil.ClientIPFromRequest(r.RemoteAddr, s.trustedProxies, r.Header)
	response := s.handler.ServeDNS(req, &edns.RequestMeta{ClientIP: clientIP, IsSecure: true, Protocol: f.proto})
	if response == req { //nolint:revive // identity guard: ServeDNS must never return the request
		response = nil
	}
	if response != nil {
		defer pool.DefaultMessage.Put(response)
	}
	if response == nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}

	// Pre-packed cache-hit wires are served verbatim — Pack would
	// re-serialize the nil RR sections into a header-only wire.
	if len(response.Data) == 0 {
		if err := response.Pack(); err != nil {
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}
	}

	sealed, err := replyCtx.SealResponse(response.Data[dns.MsgPrefixSize:])
	if err != nil {
		if log.IsDebug() {
			log.Debugf("TLS: oDoH seal response failed for %s: %v", r.URL.String(), err)
		}
		http.Error(w, "failed to encrypt oblivious response", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", config.MimeTypeODOH)
	// Encrypted with ephemeral key material — no intermediary may cache it
	// (RFC 9230 §4.1).
	w.Header().Set("Cache-Control", "no-store")
	//nolint:gosec // G705: oDoH wire format, not user-facing HTML
	_, _ = w.Write(sealed.Marshal())
}
