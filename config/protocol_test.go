package config

import (
	"slices"
	"testing"
)

// TestProtocolTableCoverage pins the vocabulary: the descriptor table is
// the single source of protocol knowledge, so its membership IS the
// protocol matrix (listener side × transport side).
func TestProtocolTableCoverage(t *testing.T) {
	wantListeners := []string{
		ProtoUDP, ProtoTCP, ProtoTLS, ProtoQUIC, ProtoHTTPS, ProtoHTTP3,
		ProtoDTLS, ProtoTLCP, ProtoHTTPTLCP, ProtoDTLCP, ProtoDNSCrypt, ProtoODoH, ProtoJSON,
	}
	wantTransports := []string{
		ProtoUDP, ProtoTCP, ProtoTLS, ProtoQUIC, ProtoHTTPS, ProtoHTTP3,
		ProtoJSON, ProtoJSON3, ProtoJSONTLCP,
		ProtoDTLS, ProtoTLCP, ProtoHTTPTLCP, ProtoDTLCP,
		ProtoDNSCrypt, ProtoDNSCryptTCP, ProtoODoH, ProtoODoH3, ProtoODoHTLCP,
		ProtoRecursive,
	}
	var gotListeners, gotTransports []string
	for _, p := range ListenerProtocols() {
		gotListeners = append(gotListeners, p.Name)
	}
	for _, p := range TransportProtocols() {
		gotTransports = append(gotTransports, p.Name)
	}
	slices.Sort(gotListeners)
	slices.Sort(wantListeners)
	slices.Sort(gotTransports)
	slices.Sort(wantTransports)
	if !slices.Equal(gotListeners, wantListeners) {
		t.Fatalf("listener protocols = %v, want %v", gotListeners, wantListeners)
	}
	if !slices.Equal(gotTransports, wantTransports) {
		t.Fatalf("transport protocols = %v, want %v", gotTransports, wantTransports)
	}
}

// TestProtocolShares pins the demux groups: any-subset coexistence within a
// group, nothing across groups, and the QUIC↔HTTP/3 byte-level exclusion.
func TestProtocolShares(t *testing.T) {
	cases := []struct {
		a, b, socket string
		want         bool
	}{
		{ProtoHTTPS, ProtoHTTPTLCP, SocketTCP, true},
		{ProtoHTTPS, ProtoDNSCrypt, SocketTCP, true},
		{ProtoHTTPTLCP, ProtoDNSCrypt, SocketTCP, false}, // star: no HTTPS anchor, no group
		{ProtoTLS, ProtoTLCP, SocketTCP, true},
		{ProtoQUIC, ProtoDTLS, SocketUDP, true},
		{ProtoQUIC, ProtoDTLCP, SocketUDP, true},
		{ProtoQUIC, ProtoDNSCrypt, SocketUDP, true},
		{ProtoDTLS, ProtoDTLCP, SocketUDP, true},
		{ProtoDTLS, ProtoHTTP3, SocketUDP, true},
		{ProtoDTLCP, ProtoDNSCrypt, SocketUDP, true},
		{ProtoDNSCrypt, ProtoHTTP3, SocketUDP, true},
		{ProtoQUIC, ProtoHTTP3, SocketUDP, false},
		{ProtoHTTPS, ProtoTLS, SocketTCP, false},
		{ProtoUDP, ProtoDNSCrypt, SocketUDP, false},
		{ProtoTCP, ProtoHTTPS, SocketTCP, false},
		{ProtoODoH, ProtoHTTPS, SocketTCP, false},
		{ProtoODoH, ProtoDNSCrypt, SocketTCP, false},
	}
	for _, tc := range cases {
		a, ok := Protocol(tc.a)
		if !ok {
			t.Fatalf("no descriptor for %s", tc.a)
		}
		if got := a.SharesWith(tc.b, tc.socket); got != tc.want {
			t.Errorf("%s vs %s on %s: SharesWith = %v, want %v", tc.a, tc.b, tc.socket, got, tc.want)
		}
		// Symmetry: B must answer identically.
		b, ok := Protocol(tc.b)
		if !ok {
			t.Fatalf("no descriptor for %s", tc.b)
		}
		if got := b.SharesWith(tc.a, tc.socket); got != tc.want {
			t.Errorf("%s vs %s on %s: SharesWith = %v, want %v (asymmetric)", tc.b, tc.a, tc.socket, got, tc.want)
		}
	}
}

// TestIsSecureProtocolClassification pins the secure classification the
// former per-callsite switch tables (internal/dnsutil, validate
// validProtocols) now read from the descriptor table.
func TestIsSecureProtocolClassification(t *testing.T) {
	secure := []string{
		ProtoTLS, ProtoQUIC, ProtoHTTPS, ProtoHTTP3, ProtoJSON, ProtoJSON3,
		ProtoODoH, ProtoDTLS, ProtoTLCP, ProtoHTTPTLCP, ProtoJSONTLCP,
		ProtoODoHTLCP, ProtoODoH3, ProtoDTLCP, ProtoDNSCrypt, ProtoDNSCryptTCP,
	}
	plain := []string{ProtoUDP, ProtoTCP, ProtoRecursive}
	for _, name := range secure {
		if !IsSecureProtocol(name) {
			t.Errorf("%s: Secure = false, want true", name)
		}
	}
	for _, name := range plain {
		if IsSecureProtocol(name) {
			t.Errorf("%s: Secure = true, want false", name)
		}
	}
}

// TestRiderMountLegality pins which listeners accept the odoh rider.
func TestRiderMountLegality(t *testing.T) {
	for _, name := range []string{ProtoHTTPS, ProtoHTTP3, ProtoHTTPTLCP} {
		p, ok := Protocol(name)
		if !ok {
			t.Fatalf("no descriptor for %s", name)
		}
		if !slices.Contains(p.AcceptsRiders, "odoh") {
			t.Errorf("%s: AcceptsRiders = %v, want odoh", name, p.AcceptsRiders)
		}
	}
	for _, name := range []string{ProtoUDP, ProtoTCP, ProtoTLS, ProtoQUIC, ProtoDNSCrypt, ProtoTLCP} {
		p, _ := Protocol(name)
		if slices.Contains(p.AcceptsRiders, "odoh") {
			t.Errorf("%s: must not accept the odoh rider", name)
		}
	}
}

// TestHTTPTLCPALPN pins HTTP/1.1-only ALPN for DoH over TLCP: net/http sees
// the TLCP conn as a plain conn, so the stack speaks HTTP/1.1 and must not
// offer h2 (gotlcp would negotiate it and the client would then send
// HTTP/2 frames the server does not speak).
func TestHTTPTLCPALPN(t *testing.T) {
	p, ok := Protocol(ProtoHTTPTLCP)
	if !ok {
		t.Fatal("HTTPTLCP descriptor missing")
	}
	if !slices.Equal(p.NextProtos, []string{"http/1.1"}) {
		t.Fatalf("HTTPTLCP NextProtos = %v, want [http/1.1]", p.NextProtos)
	}
	if !slices.Equal(NextProtoHTTPTLCP, []string{"http/1.1"}) {
		t.Fatalf("NextProtoHTTPTLCP = %v, want [http/1.1]", NextProtoHTTPTLCP)
	}
}
