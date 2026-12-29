package tls

import (
	"encoding/binary"
	"net"
	"slices"
	"testing"
	"zjdns/config"

	eTLS "gitlab.com/go-extension/tls"
	"gitlab.com/go-extension/tlsfinger"

	zdnsutil "zjdns/internal/dnsutil"
)

const fingerprintTestName = "cloudflare-dns.com"

// clientHelloProfile returns the ClientHello's cipher suites and extension
// types in wire order with the GREASE entries dropped — the parts a
// fingerprint is computed over that do not change per connection.
func clientHelloProfile(t *testing.T, hello []byte) (ciphers, exts []uint16) {
	t.Helper()
	pos := 2 + 32              // legacy_version + random
	pos += 1 + int(hello[pos]) // legacy_session_id
	cipherEnd := pos + 2 + int(binary.BigEndian.Uint16(hello[pos:pos+2]))
	for pos += 2; pos+2 <= cipherEnd; pos += 2 {
		if v := binary.BigEndian.Uint16(hello[pos : pos+2]); !zdnsutil.IsGREASE(v) {
			ciphers = append(ciphers, v)
		}
	}
	pos += 1 + int(hello[pos]) // legacy_compression_methods
	extEnd := pos + 2 + int(binary.BigEndian.Uint16(hello[pos:pos+2]))
	for pos += 2; pos+4 <= extEnd; {
		extType := binary.BigEndian.Uint16(hello[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(hello[pos+2 : pos+4]))
		if !zdnsutil.IsGREASE(extType) {
			exts = append(exts, extType)
		}
		pos += 4 + extLen
	}
	return ciphers, exts
}

// emitClientHello dials a listener that never answers and returns the
// ClientHello the config put on the wire.
func emitClientHello(t *testing.T, cfg *eTLS.Config) []byte {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	done := make(chan struct{})
	go func() {
		defer close(done)
		// The listener never answers, so the handshake is expected to fail
		// — only the ClientHello it emits first matters here.
		cli, _ := eTLS.Dial("tcp", ln.Addr().String(), cfg)
		if cli != nil {
			_ = cli.Close()
		}
	}()
	srv, err := ln.Accept()
	if err != nil {
		t.Fatalf("accept: %v", err)
	}
	hello := readClientHello(t, srv)
	_ = srv.Close()
	<-done
	return hello
}

// fingerprintTestClient is a Client with the session cache New() wires in
// production.  Without one eTLS omits session_ticket and
// psk_key_exchange_modes, and the ClientHello would not be the one the wire
// ever sees from ZJDNS.
func fingerprintTestClient() *Client {
	return &Client{sessionCache: eTLS.NewLRUClientSessionCache(4)}
}

// referenceHello is a reference config under the conditions production
// always supplies: an SNI and a session cache.
func referenceHello(t *testing.T, cfg *eTLS.Config) []byte {
	t.Helper()
	cfg.ServerName = fingerprintTestName
	if cfg.ClientSessionCache == nil {
		cfg.ClientSessionCache = eTLS.NewLRUClientSessionCache(4)
	}
	return emitClientHello(t, cfg)
}

// TestFingerprintBrowserMatchesPreset pins every browser profile: the
// production eTLSClientConfig must put the same cipher list and extension
// set on the wire as tlsfinger's own preset for that browser.  Pins, the
// session cache and KTLS are stamped on top — none of that may move a byte
// of the profile, or the "browser" is a ClientHello of its own.
func TestFingerprintBrowserMatchesPreset(t *testing.T) {
	for name, finger := range browserFingerprints {
		t.Run(name, func(t *testing.T) {
			cfg := fingerprintTestClient().eTLSClientConfig(&config.UpstreamServer{
				Protocol: config.ProtoHTTPS, TLSFingerprint: name,
				Address: "1.1.1.1:443", ServerName: fingerprintTestName,
			})
			ours := emitClientHello(t, cfg)
			preset := referenceHello(t, finger.Clone())
			oc, oe := clientHelloProfile(t, ours)
			pc, pe := clientHelloProfile(t, preset)
			if !slices.Equal(oc, pc) {
				t.Errorf("cipher list drifted from the %s preset:\n got % x\nwant % x", name, oc, pc)
			}
			if len(oe) < 8 {
				t.Fatalf("suspiciously short extension list for a browser profile: %v", oe)
			}
			// Firefox and Safari keep a fixed extension order, so it must
			// match.  Chromium's presets shuffle their extensions per
			// ClientHello as the browser does — random on both sides, so
			// there only the set can be pinned, and the shuffle flag must
			// survive our stamps.
			if !finger.ShuffleExtensions && !slices.Equal(oe, pe) {
				t.Errorf("extension order drifted from the %s preset:\n got %v\nwant %v", name, oe, pe)
			}
			if cfg.ShuffleExtensions != finger.ShuffleExtensions {
				t.Errorf("%s profile: ShuffleExtensions = %v, preset has %v", name, cfg.ShuffleExtensions, finger.ShuffleExtensions)
			}
			slices.Sort(oe)
			slices.Sort(pe)
			if !slices.Equal(oe, pe) {
				t.Errorf("extension set drifted from the %s preset:\n got %v\nwant %v", name, oe, pe)
			}
			// No browser offers these — that is the point of the profile.
			if slices.Contains(oc, eTLS.TLS_SM4_GCM_SM3) || slices.Contains(oc, eTLS.TLS_AEGIS_128L_SHA256) {
				t.Errorf("%s profile must not offer RFC 8998 or AEGIS suites: % x", name, oc)
			}
		})
	}
	// Certificate compression survives the profiles, so RFC 8879 upstreams
	// keep their smaller certificate flights.
	firefox := emitClientHello(t, fingerprintTestClient().eTLSClientConfig(&config.UpstreamServer{
		Protocol: config.ProtoHTTPS, TLSFingerprint: config.TLSFingerprintFirefox,
		Address: "1.1.1.1:443", ServerName: fingerprintTestName,
	}))
	if algs := clientHelloCompressionAlgorithms(firefox); !slices.Contains(algs, uint16(eTLS.Zlib)) || !slices.Contains(algs, uint16(eTLS.Brotli)) {
		t.Errorf("firefox profile must still advertise compress_certificate zlib+brotli, got %v", algs)
	}
}

// TestFingerprintPolicyDefault pins the default: an upstream without
// tls_fingerprint offers the full capability set, whichever protocol it
// rides — the handshake can reach an SM-only resolver as much as a
// mainstream one — and an explicit value overrides it.
func TestFingerprintPolicyDefault(t *testing.T) {
	c := fingerprintTestClient()
	for _, proto := range []string{config.ProtoTLS, config.ProtoHTTPS, config.ProtoJSON, config.ProtoODoH} {
		hello := emitClientHello(t, c.eTLSClientConfig(&config.UpstreamServer{Protocol: proto, Address: "1.1.1.1:853"}))
		if ciphers, _ := clientHelloProfile(t, hello); !slices.Contains(ciphers, eTLS.TLS_SM4_GCM_SM3) {
			t.Errorf("a %s upstream without tls_fingerprint must keep the RFC 8998 suites", proto)
		}
	}

	firefox := emitClientHello(t, c.eTLSClientConfig(&config.UpstreamServer{
		Protocol: config.ProtoHTTPS, TLSFingerprint: config.TLSFingerprintFirefox, Address: "1.1.1.1:443", ServerName: fingerprintTestName,
	}))
	fc, fe := clientHelloProfile(t, firefox)
	pc, pe := clientHelloProfile(t, referenceHello(t, tlsfinger.Finger_Firefox.Clone()))
	if !slices.Equal(fc, pc) || !slices.Equal(fe, pe) {
		t.Error("an explicit tls_fingerprint must override the default")
	}
}

// TestFingerprintGoIsTheStandardLibraryHello pins the go profile: eTLS's
// defaults, which is the standard library's ClientHello — none of eTLS's
// extended suites, curves or the compress_certificate extension.
func TestFingerprintGoIsTheStandardLibraryHello(t *testing.T) {
	ours := emitClientHello(t, fingerprintTestClient().eTLSClientConfig(&config.UpstreamServer{
		Protocol: config.ProtoTLS, TLSFingerprint: config.TLSFingerprintGo, Address: "1.1.1.1:853", ServerName: fingerprintTestName,
	}))
	oc, oe := clientHelloProfile(t, ours)
	bc, be := clientHelloProfile(t, referenceHello(t, &eTLS.Config{}))
	if !slices.Equal(oc, bc) || !slices.Equal(oe, be) {
		t.Errorf("go profile must be a bare eTLS.Config{} ClientHello:\n got ciphers % x exts %v\nwant ciphers % x exts %v", oc, oe, bc, be)
	}
	if slices.Contains(oc, eTLS.TLS_SM4_GCM_SM3) || slices.Contains(oc, eTLS.TLS_AEGIS_128L_SHA256) {
		t.Errorf("go profile must not offer RFC 8998 or AEGIS suites: % x", oc)
	}
	if clientHelloCompressionAlgorithms(ours) != nil {
		t.Error("go profile must not advertise compress_certificate")
	}
}

// TestFingerprintConfigDoesNotTouchThePreset guards the shared
// package-level presets: every profile handed out must be a private copy.
func TestFingerprintConfigDoesNotTouchThePreset(t *testing.T) {
	for name, finger := range browserFingerprints {
		before := finger.Clone()
		cfg := fingerprintConfig(name)
		cfg.ServerName = "mutated.example"
		cfg.CipherSuites = nil
		if finger.ServerName != before.ServerName || !slices.Equal(finger.CipherSuites, before.CipherSuites) {
			t.Errorf("%s: fingerprintConfig handed out the package-level preset, not a clone", name)
		}
	}
}
