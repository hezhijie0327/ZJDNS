package edns

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"sync/atomic"
	"time"
	"zjdns/internal/log"
	"zjdns/internal/siphash"

	"codeberg.org/miekg/dns"
)

// CookieOption holds the parsed client and server DNS Cookie values.
type CookieOption struct {
	ClientCookie []byte
	ServerCookie []byte
}

// CookieValStatus encodes the RFC 9018 validation outcome.
type CookieValStatus int

// secretPair holds the three most recent cookie signing secrets, retaining
// previous and older secrets to validate cookies issued before the last rotation.
type secretPair struct {
	current  []byte // active signing secret, 16 bytes
	previous []byte // previous secret retained for validation
	older    []byte // retained for one extra rotation cycle
}

// CookieGenerator creates and validates DNS Cookies using SipHash-2-4 per
// RFC 9018 ("Interoperable DNS Server Cookie").
type CookieGenerator struct {
	secrets atomic.Pointer[secretPair]
}

const (
	CookieValid      CookieValStatus = iota // hash matches, timestamp within renewal window
	CookieValidRenew                        // hash matches, but timestamp >30 min — reissue
	CookieExpired                           // timestamp >1 h — reject
	CookieFuture                            // timestamp >5 min in the future — reject
	CookieInvalid                           // version/hash mismatch or malformed
)

// Cookie length constants (RFC 7873 §5.2.2, RFC 9018).
const (
	DefaultCookieClientLen = 8
	DefaultCookieServerLen = 16
	// MaxCookieLen is the largest legal COOKIE option — "valid cookie
	// lengths are 8 and 16 to 40 inclusive" (RFC 7873 §5.2.2); longer is
	// FORMERR.  RFC 9018 sizes the server cookie it constructs (§4.4) and
	// amends no option-length limit.
	MaxCookieLen           = 40
	cookieVersion    uint8 = 1
	cookieSigOffset        = 8 // siphash starts at byte 8 of the server cookie
	cookieSecretSize       = 16
)

// RFC 9018 §4.3 time boundaries.
const (
	cookieServerLifetime = 1 * time.Hour
	cookieRenewThreshold = 30 * time.Minute
	cookieFutureMax      = 5 * time.Minute
)

// timeNow returns the current Unix timestamp. Factored as a package-level
// variable so tests can inject a deterministic clock.
var timeNow = func() uint32 { return uint32(log.NowUnix()) }

// NewCookieGenerator creates a CookieGenerator with a random 16-byte secret.
// Returns an error if the system CSPRNG is unavailable.
func NewCookieGenerator() (*CookieGenerator, error) {
	secret := make([]byte, cookieSecretSize)
	if _, err := rand.Read(secret); err != nil {
		return nil, fmt.Errorf("system CSPRNG unavailable: %w", err)
	}
	cg := &CookieGenerator{}
	cg.secrets.Store(&secretPair{current: secret})
	return cg, nil
}

// SetCookieSecret seeds the signing secret from configuration (RFC 9018
// §4.4: "The Server Secret MUST be configurable to make sure that servers
// in an anycast network return consistent results").  The current secret is
// replaced wholesale; the scheduled rotation afterwards proceeds as usual.
// Returns an error when the secret is not exactly 16 bytes.
func (c *CookieGenerator) SetCookieSecret(secret []byte) error {
	if len(secret) != cookieSecretSize {
		return fmt.Errorf("cookie secret must be %d bytes, got %d", cookieSecretSize, len(secret))
	}
	seeded := make([]byte, cookieSecretSize)
	copy(seeded, secret)
	c.secrets.Store(&secretPair{current: seeded})
	return nil
}

// RotateSecret rotates the cookie signing secret, keeping the previous one for
// validation.  Returns an error if the system CSPRNG is unavailable; the
// existing secret remains valid.
func (c *CookieGenerator) RotateSecret() error {
	if c == nil {
		return nil
	}
	newSecret := make([]byte, cookieSecretSize)
	if _, err := rand.Read(newSecret); err != nil {
		return fmt.Errorf("system CSPRNG unavailable: %w", err)
	}
	old := c.secrets.Load()
	if old == nil {
		c.secrets.Store(&secretPair{current: newSecret})
		return nil
	}
	c.secrets.Store(&secretPair{current: newSecret, previous: old.current, older: old.previous})
	return nil
}

func (c *CookieGenerator) loadSecrets() *secretPair {
	if c == nil {
		return nil
	}
	return c.secrets.Load()
}

// GenerateServerCookie builds an RFC 9018 server cookie from the client IP
// and client cookie.
//
// Wire format (16 bytes):
//
//	[0]     version (1)
//	[1:4]   reserved (0)
//	[4:8]   timestamp (Unix, uint32 big-endian)
//	[8:16]  SipHash-2-4(clientCookie | version | reserved | timestamp | clientIP)
func (c *CookieGenerator) GenerateServerCookie(clientIP net.IP, clientCookie []byte) []byte {
	sp := c.loadSecrets()
	if sp == nil || len(clientCookie) != DefaultCookieClientLen {
		return nil
	}

	var key [cookieSecretSize]byte
	copy(key[:], sp.current)

	ts := timeNow()
	serverCookie := make([]byte, DefaultCookieServerLen)
	serverCookie[0] = cookieVersion
	// bytes 1-3 are zero (reserved) — we set them as the generator
	binary.BigEndian.PutUint32(serverCookie[4:8], ts)

	var reserved [3]byte // zero
	sig := rfc9018MAC(&key, clientCookie, reserved, ts, clientIP)
	copy(serverCookie[cookieSigOffset:], sig[:])

	return serverCookie
}

// IsServerCookieValid validates an RFC 9018 server cookie against all
// active secrets.
func (c *CookieGenerator) IsServerCookieValid(clientIP net.IP, clientCookie, serverCookie []byte) CookieValStatus {
	sp := c.loadSecrets()
	if sp == nil || len(clientCookie) != DefaultCookieClientLen || len(serverCookie) != DefaultCookieServerLen {
		return CookieInvalid
	}
	if serverCookie[0] != cookieVersion {
		return CookieInvalid
	}

	ts := binary.BigEndian.Uint32(serverCookie[4:8])
	now := timeNow()

	// RFC 9018 §4.3 — time boundary checks using Serial Number Arithmetic
	// (RFC 1982). compare1982 handles the 32-bit timestamp wrap.
	var needsRenew bool
	cmp := compare1982(now, ts)
	if cmp > 0 {
		// Cookie is in the past (now > ts).
		age := subtract1982(now, ts)
		if age > uint32(cookieServerLifetime.Seconds()) {
			return CookieExpired
		}
		if age > uint32(cookieRenewThreshold.Seconds()) {
			needsRenew = true
		}
	} else if cmp < 0 {
		// Cookie is in the future (ts > now).
		skew := subtract1982(ts, now)
		if skew > uint32(cookieFutureMax.Seconds()) {
			return CookieFuture
		}
	}

	var sig [8]byte
	copy(sig[:], serverCookie[cookieSigOffset:])

	// Extract received reserved bytes for inclusion in hash
	// per RFC 9018 §4.2 — use the received value, not zero.
	var reserved [3]byte
	copy(reserved[:], serverCookie[1:4])

	// Try every known secret: current, previous, older.
	secrets := [][]byte{sp.current, sp.previous, sp.older}
	for i, secret := range secrets {
		if len(secret) != cookieSecretSize {
			continue
		}
		var key [cookieSecretSize]byte
		copy(key[:], secret)

		expect := rfc9018MAC(&key, clientCookie, reserved, ts, clientIP)
		// Constant-time compare: the MAC is keyed with the server secret —
		// a short-circuiting array compare leaks the match position through
		// timing.
		if subtle.ConstantTimeCompare(sig[:], expect[:]) == 1 {
			if i > 0 || needsRenew {
				// Validated with a staging/old secret or needs a
				// fresher timestamp — tell the client to renew.
				return CookieValidRenew
			}
			return CookieValid
		}
	}
	return CookieInvalid
}

// rfc9018MAC computes the 8-byte SipHash-2-4 authenticator used in RFC 9018
// server cookies.
//
// Input (per §4.2):
//
//	clientCookie (8) | version (1) | reserved (3) | timestamp (4) | clientIP (4 or 16)
//
// RFC 9018 §4.4: IPv4 addresses use the 4-byte wire form;
// IPv6 use the full 16 bytes.  Distinct lengths prevent
// cross-address-family substitution attacks.
func rfc9018MAC(key *[16]byte, clientCookie []byte, reserved [3]byte, timestamp uint32, clientIP net.IP) [8]byte {
	var buf [36]byte // 8+1+3+4+16 = 32 bytes used; 36 covers the v6 copy in one place
	n := copy(buf[:], clientCookie[:8])
	buf[n] = cookieVersion
	n++
	copy(buf[n:], reserved[:])
	n += 3
	binary.BigEndian.PutUint32(buf[n:], timestamp)
	n += 4

	ipLen := 16
	ip := clientIP.To4()
	if ip == nil {
		ip = clientIP.To16()
		if ip == nil {
			ip = net.IPv4zero.To4()
			ipLen = 4 // ip is 4 bytes
		}
	} else {
		ipLen = 4
	}
	copy(buf[n:], ip) // 4 or 16 bytes

	var mac [8]byte
	sum := siphash.Sum64(key, buf[:n+ipLen])
	binary.LittleEndian.PutUint64(mac[:], sum)
	return mac
}

// compare1982 compares two uint32 values using Serial Number Arithmetic
// (RFC 1982). Returns -1 if a < b, 0 if a == b, 1 if a > b.
func compare1982(a, b uint32) int {
	if a == b {
		return 0
	}
	if a-b <= 0x7FFFFFFF {
		return 1 // a > b
	}
	return -1 // a < b
}

// subtract1982 returns a - b using Serial Number Arithmetic (RFC 1982 §2) for
// unsigned 32-bit values, suitable for timestamp comparison.
func subtract1982(a, b uint32) uint32 {
	//nolint:gosec // G115: RFC 1982 serial number arithmetic — sign conversion is intentional
	return uint32(int64(a) - int64(b))
}

// BuildCookieResponse builds a hex-encoded cookie string from client and
// server cookies.
func BuildCookieResponse(clientCookie, serverCookie []byte) string {
	if len(clientCookie) != DefaultCookieClientLen {
		return ""
	}
	var cookie [DefaultCookieClientLen + DefaultCookieServerLen]byte
	n := copy(cookie[:], clientCookie)
	copy(cookie[n:], serverCookie)
	return hex.EncodeToString(cookie[:])
}

// ParseCookie extracts the DNS Cookie option from a DNS message.
// Returns (nil, true) when a cookie option is present but malformed — the
// caller must reject it with FORMERR (RFC 7873 §5.2.2) rather than treating
// it as an absent cookie.
func (h *Handler) ParseCookie(msg *dns.Msg) (*CookieOption, bool) {
	if h == nil || msg == nil {
		return nil, false
	}
	for _, rr := range msg.Pseudo {
		cookie, ok := rr.(*dns.COOKIE)
		if !ok {
			continue
		}
		cookieBytes, err := hex.DecodeString(cookie.Cookie)
		if err != nil || len(cookieBytes) < DefaultCookieClientLen {
			return nil, true
		}
		clientCookie := cookieBytes[:DefaultCookieClientLen]
		var serverCookie []byte
		if len(cookieBytes) > DefaultCookieClientLen {
			serverCookie = cookieBytes[DefaultCookieClientLen:]
		}
		return &CookieOption{
			ClientCookie: clientCookie,
			ServerCookie: serverCookie,
		}, false
	}
	return nil, false
}

// ── SipHash-2-4 ───────────────────────────────────────────────────────────
//
// SipHash-2-4 MAC computation is delegated to internal/siphash for
// reuse and independent testability.  See RFC 9018 §4.4 for the MAC
// construction used with DNS Cookies.
