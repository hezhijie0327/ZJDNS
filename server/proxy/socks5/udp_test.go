package socks5

import (
	"net"
	"testing"
)

// TestUDPConnReadPreservesNetError pins the net.Error identity contract of
// socks5UDPConn.Read: read errors that implement net.Error must pass a bare
// type assertion through unwrapped — consumers (gotlcp's DTLCP retransmit
// path) decide on `err.(net.Error)`, and a fmt.Errorf wrap breaks them
// (same contract as ReadFrom).
func TestUDPConnReadPreservesNetError(t *testing.T) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	udp := conn.(*net.UDPConn)
	if err := udp.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	c := &socks5UDPConn{conn: udp, done: func() {}}
	_, err = c.Read(make([]byte, 64))
	if err == nil {
		t.Fatal("Read on a closed conn must fail")
	}
	if _, ok := err.(net.Error); !ok { //nolint:errorlint // the bare assertion is the contract under test
		t.Fatalf("Read error %T fails the bare net.Error assertion: %v", err, err)
	}
}

// TestParseDatagramMalformed pins the header bounds of parseDatagram: a
// datagram that ends inside the address header must be rejected with an
// error, never panic — the bytes come off the wire from a hostile proxy or
// an on-path spoofer of the relay 5-tuple.
func TestParseDatagramMalformed(t *testing.T) {
	cases := []struct {
		name string
		raw  []byte
	}{
		{"empty", nil},
		{"three bytes", []byte{0x00, 0x00, 0x00}},
		{"domain atyp without length byte", []byte{0x00, 0x00, 0x00, 0x03}},
		{"domain length beyond buffer", []byte{0x00, 0x00, 0x00, 0x03, 0x10, 0x61}},
		{"ipv4 truncated", []byte{0x00, 0x00, 0x00, 0x01, 0x0a, 0x00}},
		{"ipv6 truncated", []byte{0x00, 0x00, 0x00, 0x04, 0x20, 0x01}},
		{"reserved byte set", []byte{0x00, 0x01, 0x00, 0x01, 0x0a, 0x00, 0x00, 0x01, 0x00, 0x35}},
		{"fragment byte set", []byte{0x00, 0x00, 0x01, 0x01, 0x0a, 0x00, 0x00, 0x01, 0x00, 0x35}},
		{"unknown atyp", []byte{0x00, 0x00, 0x00, 0x09, 0x0a, 0x00, 0x00, 0x01, 0x00, 0x35}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dg, src, err := parseDatagram(tc.raw)
			if err == nil {
				t.Fatalf("parseDatagram(%v) = %+v (src %v), want an error", tc.raw, dg, src)
			}
		})
	}
}
