package dnsutil

import (
	"errors"
	"net"
	"os"
	"runtime"
	"strings"
	"syscall"
	"testing"
)

func TestTryBind_Success(t *testing.T) {
	err := TryBind("tcp", ":0")
	if err != nil {
		t.Fatalf("TryBind tcp :0: %v", err)
	}
	err = TryBind("udp", ":0")
	if err != nil {
		t.Fatalf("TryBind udp :0: %v", err)
	}
}

func TestTryBind_AddrInUse(t *testing.T) {
	l, err := net.Listen("tcp", ":0") //nolint:gosec // G102: test binds all interfaces
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	addr := l.Addr().String()

	err = TryBind("tcp", addr)
	if !isAddrInUse(err) {
		t.Fatalf("expected EADDRINUSE, got %v", err)
	}
}

func TestTryBind_UDPAddrInUse(t *testing.T) {
	pc, err := net.ListenPacket("udp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pc.Close() }()
	addr := pc.LocalAddr().String()

	err = TryBind("udp", addr)
	if !isAddrInUse(err) {
		t.Fatalf("expected EADDRINUSE, got %v", err)
	}
}

func TestTryBind_UDP4(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	addr := l.Addr().String()

	err = TryBind("tcp4", addr)
	if !isAddrInUse(err) {
		t.Fatalf("expected EADDRINUSE, got %v", err)
	}
}

func TestResolveBindAddrs_PerInterface(t *testing.T) {
	port := findDualPort(t)

	for _, netw := range []string{"tcp", "udp"} {
		addrs, err := ResolveBindAddrs(netw, port)
		if err != nil {
			t.Fatalf("%s: unexpected error: %v", netw, err)
		}
		if len(addrs) == 0 {
			t.Fatalf("%s: expected at least one address", netw)
		}
		for _, addr := range addrs {
			host, _, _ := net.SplitHostPort(addr)
			if host == "" {
				t.Errorf("%s: unexpected wildcard address %q", netw, addr)
			}
		}
	}
}

func TestResolveBindAddrs_SkipsOccupied(t *testing.T) {
	port := findFreePort(t)
	l, err := net.Listen("tcp", "127.0.0.1:"+port)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()

	addrs, err := ResolveBindAddrs("tcp", port)
	if err != nil {
		t.Skipf("no free addresses: %v", err)
	}
	for _, addr := range addrs {
		if addr == "127.0.0.1:"+port {
			t.Errorf("occupied address should be skipped")
		}
	}
}

func TestResolveBindAddrs_InvalidNetwork(t *testing.T) {
	_, err := ResolveBindAddrs("invalid", "12345")
	if err == nil {
		t.Fatal("expected error for invalid network")
	}
}

func TestResolveBindAddrs_Format(t *testing.T) {
	port := findFreePort(t)
	addrs, err := ResolveBindAddrs("tcp", port)
	if err != nil {
		t.Fatal(err)
	}
	for _, addr := range addrs {
		host, p, err := net.SplitHostPort(addr)
		if err != nil {
			t.Errorf("address %q is not valid host:port: %v", addr, err)
		}
		if p != port {
			t.Errorf("expected port %s, got %s in %q", port, p, addr)
		}
		if host == "" {
			t.Errorf("wildcard address should not appear: %q", addr)
			continue
		}
		if ip := net.ParseIP(host); ip == nil {
			t.Errorf("address %q has invalid IP: %s", addr, host)
		}
	}
}

func TestTryBind_RandomPort(t *testing.T) {
	for i := range 10 {
		err := TryBind("tcp", ":0")
		if err != nil {
			t.Fatalf("TryBind :0 iteration %d: %v", i, err)
		}
	}
}

// --- helpers ---

func findFreePort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", ":0") //nolint:gosec // G102: test binds all interfaces
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	_, port, err := net.SplitHostPort(l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return port
}

func isAddrInUse(err error) bool {
	if opErr, ok := errors.AsType[*net.OpError](err); ok {
		if syscallErr, ok := errors.AsType[*os.SyscallError](opErr.Err); ok {
			if errors.Is(syscallErr.Err, syscall.EADDRINUSE) {
				return true
			}
		}
		// Windows: WSAEADDRINUSE (10048) doesn't match syscall.EADDRINUSE
		// because Go maps Winsock errors to a separate numbering space.
		// Fall back to string matching only on Windows to avoid false
		// positives on other platforms.
		if runtime.GOOS == "windows" {
			return isAddrInUseString(opErr.Error())
		}
	}
	return false
}

// isAddrInUseString provides a platform-independent fallback for EADDRINUSE
// detection when the error number doesn't match syscall.EADDRINUSE (e.g.
// Windows WSAEADDRINUSE).
func isAddrInUseString(msg string) bool {
	return strings.Contains(msg, "address") && (strings.Contains(msg, "use") || strings.Contains(msg, "usage"))
}

// --- benchmarks ---

func BenchmarkTryBind(b *testing.B) {
	for b.Loop() {
		_ = TryBind("tcp", ":0")
	}
}

func BenchmarkResolveBindAddrs(b *testing.B) {
	for b.Loop() {
		_, _ = ResolveBindAddrs("tcp", "0")
	}
}

// findDualPort returns a port number that binds on both TCP and UDP.  A port
// one transport hands out may be unusable on the other — Windows reserves
// dynamic port ranges for Hyper-V/WSL per transport — so the TCP-probed port
// is tried first and a UDP-probed one second.
func findDualPort(t *testing.T) string {
	t.Helper()
	udpProbed := func(t *testing.T) string {
		pc, err := net.ListenPacket("udp", ":0") //nolint:gosec // G102: test binds all interfaces
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = pc.Close() }()
		_, port, err := net.SplitHostPort(pc.LocalAddr().String())
		if err != nil {
			t.Fatal(err)
		}
		return port
	}
	for _, probe := range []func(*testing.T) string{findFreePort, udpProbed} {
		for range 5 {
			port := probe(t)
			if _, err := ResolveBindAddrs("tcp", port); err != nil {
				continue
			}
			if _, err := ResolveBindAddrs("udp", port); err != nil {
				continue
			}
			return port
		}
	}
	t.Fatal("no port resolves on both TCP and UDP")
	return ""
}
