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
		ProtoDTLS, ProtoTLCP, ProtoHTTPTLCP, ProtoDTLCP, ProtoDNSCrypt, ProtoODOH,
	}
	wantTransports := []string{
		ProtoUDP, ProtoTCP, ProtoTLS, ProtoQUIC, ProtoHTTPS, ProtoHTTP3,
		ProtoDTLS, ProtoTLCP, ProtoHTTPTLCP, ProtoDTLCP,
		ProtoDNSCrypt, ProtoDNSCryptTCP, ProtoODOH, ProtoODOH3, ProtoODOHTLCP,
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
		{ProtoODOH, ProtoHTTPS, SocketTCP, false},
		{ProtoODOH, ProtoDNSCrypt, SocketTCP, false},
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
		ProtoTLS, ProtoQUIC, ProtoHTTPS, ProtoHTTP3, ProtoODOH, ProtoDTLS,
		ProtoTLCP, ProtoHTTPTLCP, ProtoODOHTLCP, ProtoODOH3, ProtoDTLCP,
		ProtoDNSCrypt, ProtoDNSCryptTCP,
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
