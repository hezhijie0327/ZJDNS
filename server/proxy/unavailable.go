// The fail-closed dialer: an upstream whose proxy failed to construct must
// not degrade to direct dialing — a typo'd proxy URL would otherwise reroute
// upstream traffic plaintext-direct while the server runs on.  The Stack
// hands this dialer to every line whose upstream names a proxy; every dial
// fails with the redacted proxy identity until the operator fixes the URL
// (the failure is not cached, so a fixed URL recovers without a restart).

package proxy

import (
	"context"
	"fmt"
	"net"
)

// UnavailableDialer fails every dial with the named proxy identity.
type UnavailableDialer struct {
	proxy string // redacted proxy identity the error names (no credentials)
}

var _ Dialer = (*UnavailableDialer)(nil)

// NewUnavailableDialer returns the fail-closed dialer for proxy (redacted —
// no credentials).
func NewUnavailableDialer(proxy string) *UnavailableDialer {
	return &UnavailableDialer{proxy: proxy}
}

func (d *UnavailableDialer) err() error {
	return fmt.Errorf("proxy dialer unavailable for %s", d.proxy)
}

// DialContext implements Dialer.
func (d *UnavailableDialer) DialContext(_ context.Context, _, _ string) (net.Conn, error) {
	return nil, d.err()
}

// DialUDP implements Dialer.
func (d *UnavailableDialer) DialUDP(_ context.Context, _ string) (net.Conn, error) {
	return nil, d.err()
}

// ListenPacket implements Dialer.
func (d *UnavailableDialer) ListenPacket(_ context.Context) (net.PacketConn, error) {
	return nil, d.err()
}
