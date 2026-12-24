// Package dnsutil provides utility functions for DNS operations.
package dnsutil

import (
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"zjdns/internal/log"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// HandshakeInfo carries the negotiated parameters from a TLS, TLCP, DTLS, or
// DTLCP handshake.  Zero-value fields are omitted from the log output.
//
// This type lives in dnsutil (a foundation package) rather than in the TLS or
// TLCP protocol packages to break the import cycle: both server/protocol/tls
// and server/protocol/tlcp (and their dtls/dtlcp counterparts) would need to
// import a shared HandshakeInfo type, but each protocol package may import
// dnsutil for other helpers.  A type in a third shared package would create
// the same cycle since neither protocol can import the other.
type HandshakeInfo struct {
	Role       string // log prefix: "TLS", "TLCP", "UPSTREAM"
	Direction  string // "handshake from" (server) or "negotiated for" (client)
	RemoteAddr string // peer address, hostname, or "client"
	Version    uint16 // protocol version codepoint (0 if unknown, e.g. DTLS)
	Cipher     string // cipher suite name (e.g. "TLS_AES_256_GCM_SHA384", "ECC_SM4_GCM_SM3")
	Group      string // key exchange group (e.g. "X25519", "SM2"; empty if N/A)
	Resumed    bool   // session resumption
	ALPN       string // negotiated ALPN protocol (empty if none)
	// JA3 is the peer's ClientHello in JA3 string form (dnsutil.JA3) —
	// server side only, where the hello's lists are in hand.
	JA3 string
	// Profile is the ClientHello profile this side sent under
	// (UpstreamServer.TLSFingerprint) — client side only.
	Profile string
}

// DNSFramePrefixLen is the number of bytes used for the 2-byte DNS message
// length prefix in TCP, DoT, and DoQ transports (RFC 1035 §4.2.2, RFC 9250).
const (
	DNSFramePrefixLen        = 2
	defaultPanicStackBufSize = 8192
)

// reportedPanics samples HandlePanic/LogPanic per operation: the first
// occurrence of an operation logs the full stack at Warn, repeats stay
// visible at Debug only — a crafted packet that reliably panics a parser
// must not turn into an unbounded Warn + stack-dump stream (log flood and
// CPU amplification under load).
var reportedPanics sync.Map

// CloseWithLog closes a resource and logs any error that occurs.
// The prefix parameter sets the log component prefix (e.g., "SERVER", "TLS").
// A resource that is already closed is the intended end state, not a
// failure: the shutdown sweep closes its listeners a second time after
// http.Server.Shutdown already did, so net.ErrClosed is not logged.
func CloseWithLog(c io.Closer, name, prefix string) {
	if c == nil {
		return
	}
	if err := c.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		log.Warnf("%s: close %s failed: %v", prefix, name, err)
	}
}

// HandlePanic recovers from a panic and reports it via LogPanic.  The 8KB
// stack buffer is allocated only inside the panic branch — the hot path
// (no panic) performs zero allocation.
func HandlePanic(operation string) {
	if r := recover(); r != nil {
		LogPanic(operation, r)
	}
}

// LogPanic reports an already-recovered panic value, sampled per operation:
// the first occurrence logs the full stack at Warn, repeats at Debug only
// (see reportedPanics).
func LogPanic(operation string, r any) {
	if _, dup := reportedPanics.LoadOrStore(operation, struct{}{}); dup {
		log.Debugf("PANIC: [%s] recovered again: %v", operation, r)
		return
	}
	buf := make([]byte, defaultPanicStackBufSize)
	n := runtime.Stack(buf, false)
	// One line: the log layer flattens embedded newlines, so the stack
	// travels %q-escaped instead of as a "Stack:" block that renders as one
	// giant line anyway.
	log.Warnf("PANIC: [%s] recovered: %v | stack=%q", operation, r, buf[:n])
}

// IsValidFilePath validates a file path for security and existence.
func IsValidFilePath(path string) bool {
	abs, err := filepath.Abs(path)
	if err != nil {
		return false
	}
	// Resolve symlinks BEFORE cleaning: a .. component traverses through the
	// symlink target (e.g. /tmp/link -> /etc, then /tmp/link/../passwd), so
	// resolving first prevents symlink-based traversal (e.g. /tmp/link ->
	// /etc/passwd). Clean afterwards so the prefix check sees the real path.
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		abs = filepath.Clean(resolved)
	} else {
		abs = filepath.Clean(abs)
	}

	for _, root := range dangerousRoots {
		if isUnderDir(abs, root) {
			return false
		}
	}
	info, err := os.Lstat(abs)
	if err != nil {
		return false
	}

	if info.Mode()&os.ModeSymlink != 0 {
		return false
	}
	return info.Mode().IsRegular()
}

// isUnderDir reports whether path is dir itself or lies beneath it.
func isUnderDir(path, dir string) bool {
	rel, err := filepath.Rel(dir, path)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

// ExtractIP returns the IP address from an A or AAAA DNS record, or nil if the
// record is neither type.
// ExtractIP accepts any to also handle *dns.A and *dns.AAAA directly;
// ExtractIPString below accepts dns.RR for type-safety at the call site.
func ExtractIP(rr any) net.IP {
	switch r := rr.(type) {
	case *dns.A:
		if r.Addr.IsValid() {
			return net.IP(r.Addr.AsSlice())
		}
	case *dns.AAAA:
		if r.Addr.IsValid() {
			return net.IP(r.Addr.AsSlice())
		}
	}
	return nil
}

// ExtractIPString returns the IP address string from an A or AAAA record.
func ExtractIPString(rr dns.RR) (string, bool) {
	switch r := rr.(type) {
	case *dns.A:
		if r.Addr.IsValid() {
			return r.Addr.String(), true
		}
	case *dns.AAAA:
		if r.Addr.IsValid() {
			return r.Addr.String(), true
		}
	}
	return "", false
}

// LogHandshake emits a debug-level log of the negotiated handshake parameters.
// It is shared by server-side listeners (inbound) and upstream clients (outbound)
// across all secure transports: TLS, DTLS, TLCP, and DTLCP.
//
// Called once per handshake — path is not hot, but we pre-size the buffer and
// avoid strconv allocations to keep it cheap.
func LogHandshake(info *HandshakeInfo) {
	if info == nil {
		return
	}
	if !log.IsDebug() {
		return
	}
	var buf strings.Builder
	buf.Grow(128) // typical line ~100-140 bytes; avoid reallocation
	buf.WriteString(info.Role)
	buf.WriteString(": ")
	buf.WriteString(info.Direction)
	buf.WriteByte(' ')
	buf.WriteString(info.RemoteAddr)
	buf.WriteString(" —")
	if info.Version != 0 {
		buf.WriteString(" version=0x")
		var vbuf [8]byte
		s := strconv.AppendUint(vbuf[:0], uint64(info.Version), 16)
		buf.Write(s)
	}
	buf.WriteString(" cipher=")
	buf.WriteString(info.Cipher)
	if info.Group != "" {
		buf.WriteString(" group=")
		buf.WriteString(info.Group)
	}
	if info.Resumed {
		buf.WriteString(" resumed=true")
	}
	if info.ALPN != "" {
		buf.WriteString(" alpn=")
		buf.WriteString(info.ALPN)
	}
	if info.Profile != "" {
		buf.WriteString(" profile=")
		buf.WriteString(info.Profile)
	}
	if info.JA3 != "" {
		buf.WriteString(" ja3=")
		buf.WriteString(info.JA3)
	}
	// buf already starts with info.Role + ": " (a canonical prefix like
	// TLS:/TLCP:/UPSTREAM:) — a hardcoded "TLS: " here duplicated the prefix
	// and misattributed TLCP/DTLCP handshakes to the TLS component.
	log.Debugf("%s", buf.String())
}

// IsTemporaryError reports whether err is a transient network error: a
// timeout, one of the errnos the platform's net layer classifies as temporary
// (an interrupted syscall, file-descriptor exhaustion), or a message naming
// itself "timeout"/"temporary".  Used by accept loops, receive loops and
// connection handlers to distinguish transient failures from permanent ones.
func IsTemporaryError(err error) bool {
	if err == nil {
		return false
	}
	ne, ok := errors.AsType[net.Error](err)
	if ok && ne.Timeout() {
		return true
	}
	if errno, ok := errors.AsType[syscall.Errno](err); ok && isTransientErrno(errno) {
		return true
	}
	// Some wrapped errors (e.g., from quic-go or io.Pipe) do not implement
	// net.Error or have lost the interface via wrapping, so we fall back to
	// substring matching as a best-effort heuristic.  This is deliberately
	// limited to "timeout" and "temporary" — the two canonical transient
	// failure keywords — to avoid false positives from unrelated error text.
	return strings.Contains(err.Error(), "timeout") || strings.Contains(err.Error(), "temporary")
}

// CloneRRs returns a deep copy of a slice of RRs. Each RR is cloned via its
// Clone method, which copies the header and record data; nil entries are
// preserved as nil.
func CloneRRs(rrs []dns.RR) []dns.RR {
	if len(rrs) == 0 {
		return nil
	}
	out := make([]dns.RR, len(rrs))
	for i, rr := range rrs {
		if rr != nil {
			out[i] = rr.Clone()
		}
	}
	return out
}

// CloneRRsFolded returns a deep copy of rrs with owner and rdata names
// folded to lowercase in the same walk — the cache's canonical-key contract
// (a mixed-case owner would be unreachable from the always-lowercase lookup
// path, draft-vixie-dnsext-dns0x20-00 §5.4) paid once instead of the
// clone-then-refold pair.  Nil entries are preserved as nil.
func CloneRRsFolded(rrs []dns.RR) []dns.RR {
	if len(rrs) == 0 {
		return nil
	}
	out := make([]dns.RR, len(rrs))
	for i, rr := range rrs {
		if rr != nil {
			clone := rr.Clone()
			foldCaseRR(clone)
			out[i] = clone
		}
	}
	return out
}

// SetQuestionAny sets the question section for ANY DNS type, including ones
// the library has no Go representation for (RFC 8906 §8.1.2: unknown-type
// queries must still be forwarded, not dropped).  Unknown types are encoded
// as an RFC 3597 question RR — RRToType resolves it back to the real type
// and Pack emits the original wire type.
func SetQuestionAny(m *dns.Msg, z string, t uint16, c ...uint16) {
	if dnsutil.SetQuestion(m, z, t, c...) != nil {
		return
	}
	class := uint16(dns.ClassINET)
	if len(c) > 0 {
		class = c[0]
	}
	m.Question = []dns.RR{&dns.RFC3597{
		Hdr:    dns.Header{Name: dnsutil.Fqdn(z), Class: class},
		RRType: t,
	}}
}

// SetReply creates a reply message from r in m: it copies the ID, opcode and
// question; the RecursionDesired, CheckingDisabled and Security bits are
// copied for query opcodes; all other sections are reset.  It replicates the
// two-argument dnsutil.SetReply removed upstream in codeberg.org/miekg/dns
// v0.6.140 (whose one-argument successor mutates the request in place,
// clashing with pooled request messages), and unlike Msg.Copy it never shares
// the Data buffer between request and reply.
func SetReply(m, r *dns.Msg) *dns.Msg {
	m.ID = r.ID
	m.Response = true
	m.Opcode = r.Opcode
	if m.Opcode == dns.OpcodeQuery {
		m.RecursionDesired = r.RecursionDesired
		m.CheckingDisabled = r.CheckingDisabled
		m.Security = r.Security
	}
	m.Flags = 0 // RFC 6891, section 6.1.4: a sender zeroes these.
	m.Rcode = dns.RcodeSuccess
	m.Question = r.Question
	m.Reset()
	return m
}
