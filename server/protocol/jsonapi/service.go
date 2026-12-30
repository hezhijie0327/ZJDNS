// The JSON API Service: the resolved per-site state and its construction.

package jsonapi

import (
	"net"
	"net/http"
	"zjdns/config"
	"zjdns/edns"
	zdnsutil "zjdns/internal/dnsutil"
)

// Service holds the JSON API state: the pipeline handler and the resolved
// sites — one mount per HTTP family plus the standalone TLS listener.
// Read-only after New.  The transports never see this type — the wiring
// hands them the middlewares and the standalone handler.
type Service struct {
	handler        edns.DNSHandler
	trustedProxies []*net.IPNet // proxy-header client-IP gate (nil = socket address only)
	domain         string       // certificate domain the SNI client-name form is relative to
	families       map[string]*familyState
	standalone     *familyState // the dedicated TLS listener site (nil = none)
}

// familyState is one serving site: the API path, the ridden listener's DoH
// path (the Accept-dispatch site; empty on the standalone listener) and the
// request metadata the site pins.  Read-only after New.
type familyState struct {
	proto     string // the ridden listener's descriptor name — the Mount key ("" on the standalone site)
	label     string // RequestMeta.Protocol — the site's own journal label
	name      string // "DoH" / "DoH3" / "DoH-TLCP" / "standalone" — log identity
	logPrefix string // canonical log prefix of the record layer ("TLS" / "TLCP")
	port      string
	path      string // the API path — matched by path (the Google form)
	dohPath   string // the ridden listener's RFC 8484 path — matched by Accept (the Cloudflare form)
	// serverName reads the SNI the client presented ("" = none on this
	// connection).
	serverName func(r *http.Request) string
	// certIdentity reads the verified mTLS client certificate's identity
	// (nil values = no certificate on this connection).
	certIdentity func(r *http.Request) (dnsNames []string, commonName string)
}

// New resolves the configured sites.  A site whose Port is empty is not
// served and reports disabled.
func New(handler edns.DNSHandler, trustedProxies []*net.IPNet, cfg *Config) *Service {
	s := &Service{
		handler:        handler,
		trustedProxies: trustedProxies,
		domain:         cfg.Domain,
		families:       make(map[string]*familyState),
	}
	fams := []struct {
		f     Family
		proto string
		label string
		name  string
		log   string
	}{
		{cfg.TLS, config.ProtoHTTPS, config.ProtoJSON, "DoH", "TLS"},
		{cfg.QUIC, config.ProtoHTTP3, config.ProtoJSON3, "DoH3", "TLS"},
		{cfg.TLCP, config.ProtoHTTPTLCP, config.ProtoJSONTLCP, "DoH-TLCP", "TLCP"},
	}
	for i := range fams {
		fam := &fams[i]
		if fam.f.Port == "" {
			continue // not mounted on this family
		}
		// A rider mount needs no extra path: the ridden listener's DoH
		// path serves the JSON form.
		s.families[fam.proto] = newFamilyState(fam.proto, fam.label, fam.name, fam.log, "", fam.f)
	}
	if cfg.Standalone.Port != "" {
		// The standalone site's path is the listener's own HTTP path — the
		// JSON API's default path (DefaultJSONPath = /dns-query) applies.
		s.standalone = newFamilyState("", config.ProtoJSON, "standalone", "TLS", config.DefaultJSONPath, cfg.Standalone)
	}
	return s
}

// newFamilyState resolves one site's Family into its serving state.  defPath
// is the site's path default: "" for a rider (an extra path is opt-in; the
// DoH path is always an endpoint), the listener path default for the
// standalone site.
func newFamilyState(proto, label, name, log, defPath string, f Family) *familyState {
	serverName := f.ServerName
	if serverName == nil {
		serverName = stdlibServerName
	}
	certIdentity := f.CertIdentity
	if certIdentity == nil {
		certIdentity = stdlibCertIdentity
	}
	return &familyState{
		proto:        proto,
		label:        label,
		name:         name,
		logPrefix:    log,
		port:         f.Port,
		path:         zdnsutil.NormalizeHTTPPath(f.Path, defPath),
		dohPath:      zdnsutil.NormalizeHTTPPath(f.DOHPath, ""),
		serverName:   serverName,
		certIdentity: certIdentity,
	}
}

// stdlibServerName reads the SNI off r.TLS — populated for crypto/tls (DoH,
// the standalone listener) and QUIC (DoH3) connections.
func stdlibServerName(r *http.Request) string {
	if r.TLS != nil {
		return r.TLS.ServerName
	}
	return ""
}

// stdlibCertIdentity reads the verified mTLS client certificate's identity
// off r.TLS — populated for crypto/tls (DoH, the standalone listener) and
// QUIC (DoH3) connections.
func stdlibCertIdentity(r *http.Request) (dnsNames []string, commonName string) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return nil, ""
	}
	leaf := r.TLS.PeerCertificates[0]
	return leaf.DNSNames, leaf.Subject.CommonName
}

// TLSStatus reports the DoH-family mount (zero value = not mounted).
// Nil-safe: a service the wiring never built reports off.
func (s *Service) TLSStatus() FamilyStatus {
	return s.mountStatus(config.ProtoHTTPS)
}

// QUICStatus reports the DoH3-family mount (zero value = not mounted).
// Nil-safe.
func (s *Service) QUICStatus() FamilyStatus {
	return s.mountStatus(config.ProtoHTTP3)
}

// TLCPStatus reports the HTTP-over-TLCP-family mount (zero value = not
// mounted).  Nil-safe.
func (s *Service) TLCPStatus() FamilyStatus {
	return s.mountStatus(config.ProtoHTTPTLCP)
}

// StandaloneStatus reports the dedicated TLS listener site (zero value =
// none).  Nil-safe.
func (s *Service) StandaloneStatus() FamilyStatus {
	if s == nil {
		return FamilyStatus{}
	}
	return s.status(s.standalone)
}

func (s *Service) mountStatus(proto string) FamilyStatus {
	if s == nil {
		return FamilyStatus{}
	}
	return s.status(s.families[proto])
}

func (s *Service) status(f *familyState) FamilyStatus {
	if s == nil || f == nil {
		return FamilyStatus{}
	}
	path := f.path
	if path == "" {
		path = f.dohPath // a rider with no extra path serves on the DoH path
	}
	return FamilyStatus{Enabled: true, Port: f.port, Path: path}
}
