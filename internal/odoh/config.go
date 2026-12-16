// Target key configurations (RFC 9230 §5) and key management: the
// ObliviousDoHConfigs blob clients fetch from /.well-known/odohconfigs, the
// per-config key_id, and the target-side key pair / lookup ring.

package odoh

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/cloudflare/circl/hpke"
	"github.com/cloudflare/circl/kem"
)

// Config is an ObliviousDoHConfigContents (RFC 9230 §5): the HPKE suite
// identifiers and the Target public key clients encrypt queries under.
type Config struct {
	KEMID     uint16
	KDFID     uint16
	AEADID    uint16
	PublicKey []byte
}

// ConfigEntry is a versioned ObliviousDoHConfig.  Entries with unknown
// versions are skipped by ParseConfigs (RFC 9230 §5).
type ConfigEntry struct {
	Version  uint16
	Contents Config
}

// Configs is a parsed ObliviousDoHConfigs list.
type Configs []ConfigEntry

// KeyPair holds a Target key pair: the published Config plus the HPKE
// private key that decrypts client queries.
type KeyPair struct {
	cfg    Config
	keyID  []byte
	suite  hpke.Suite
	scheme kem.Scheme
	sk     kem.PrivateKey
}

// PreparedConfig is a Config with the HPKE artifacts clients need for
// sealing (assembled suite, parsed KEM public key, derived key_id) cached —
// every query seals against the same fetched config, so recomputing the
// key_id (HKDF Extract+Expand) and reparsing the public key per query is
// pure hot-path waste.
type PreparedConfig struct {
	Config Config

	keyID []byte
	suite hpke.Suite
	pk    kem.PublicKey
}

// KeyRing indexes target key pairs by key_id for query decryption
// (RFC 9230 §8 step 1).
type KeyRing struct {
	byID map[string]*KeyPair
}

// legacyConfigVersion is odoh-go's pre-RFC configs version byte (0xff06):
// the contents layout is identical to ConfigVersion's, so targets still
// serving it parse unchanged.
const legacyConfigVersion uint16 = 0xff06

// Marshal encodes the ObliviousDoHConfigContents TLS-style:
// u16 kem || u16 kdf || u16 aead || u16 pk_len || pk.
func (c Config) Marshal() []byte {
	b := make([]byte, 0, 6+len(c.PublicKey))
	b = binary.BigEndian.AppendUint16(b, c.KEMID)
	b = binary.BigEndian.AppendUint16(b, c.KDFID)
	b = binary.BigEndian.AppendUint16(b, c.AEADID)
	b = binary.BigEndian.AppendUint16(b, uint16(len(c.PublicKey))) //nolint:gosec // G115: RFC 9230 public_key length is uint16-bounded (parse side enforces)
	return append(b, c.PublicKey...)
}

// KeyID derives the RFC 9230 §6.1 key identifier:
// Expand(Extract("", config), "odoh key id", Nh) under the config's KDF.
func (c Config) KeyID() []byte {
	kdf := hpke.KDF(c.KDFID)
	if !kdf.IsValid() {
		return nil
	}
	return kdf.Expand(kdf.Extract(c.Marshal(), nil), []byte(labelKeyID), uint(kdf.ExtractSize()))
}

// Prepare assembles the reusable HPKE artifacts for repeated sealing.
func (c Config) Prepare() (PreparedConfig, error) {
	s, scheme, err := suite(c.KEMID, c.KDFID, c.AEADID)
	if err != nil {
		return PreparedConfig{}, err
	}
	pk, err := scheme.UnmarshalBinaryPublicKey(c.PublicKey)
	if err != nil {
		return PreparedConfig{}, fmt.Errorf("parse target public key: %w", err)
	}
	return PreparedConfig{Config: c, keyID: c.KeyID(), suite: s, pk: pk}, nil
}

// KeyID returns the cached RFC 9230 §6.1 key identifier.
func (p *PreparedConfig) KeyID() []byte { return p.keyID }

// MarshalConfigs encodes a full ObliviousDoHConfigs blob:
// u16 total_len || sequence of (u16 version || u16 len || contents).  The
// contents length counts the 6 suite bytes, the 2-byte public_key length
// prefix, and the key itself (8 + len(pk)).
func MarshalConfigs(entries []ConfigEntry) []byte {
	n := 2
	for i := range entries {
		n += 4 + 8 + len(entries[i].Contents.PublicKey)
	}
	b := make([]byte, 0, n)
	b = binary.BigEndian.AppendUint16(b, uint16(n-2)) //nolint:gosec // G115: total configs length is uint16-bounded by construction
	for _, e := range entries {
		b = binary.BigEndian.AppendUint16(b, e.Version)
		b = binary.BigEndian.AppendUint16(b, uint16(8+len(e.Contents.PublicKey))) //nolint:gosec // G115: entry length is uint16-bounded (see Marshal)
		b = append(b, e.Contents.Marshal()...)
	}
	return b
}

// ParseConfigs decodes an ObliviousDoHConfigs blob, skipping entries with
// unsupported versions and dropping entries whose HPKE suite is unusable
// (RFC 9230 §5: clients MUST ignore them).  At least one usable entry must
// remain.
func ParseConfigs(b []byte) (Configs, error) {
	if len(b) < 2 {
		return nil, errors.New("config list too short")
	}
	total := int(binary.BigEndian.Uint16(b))
	// The structure is exactly 2 + total_length bytes (RFC 9230 §5): a
	// byte past the declared length is not part of it.
	if len(b) < total+2 {
		return nil, errors.New("truncated config list")
	}
	if len(b) > total+2 {
		return nil, errors.New("trailing bytes after config list")
	}
	s := b[2 : total+2]
	var out Configs
	for len(s) > 0 {
		if len(s) < 4 {
			return nil, errors.New("truncated config entry header")
		}
		version := binary.BigEndian.Uint16(s)
		length := int(binary.BigEndian.Uint16(s[2:]))
		if len(s) < 4+length {
			return nil, errors.New("truncated config entry")
		}
		entry := s[4 : 4+length]
		s = s[4+length:]
		// entry[6:8] is the contents public_key length — the entry length
		// must be exactly the 8 header bytes plus it (cheap structural
		// pre-filter; parseConfigContents re-validates in full).
		// 0xff06 is odoh-go's draft-era version byte — same contents
		// layout, still served by older deployments; accept it as an alias
		// (routedns's client reads such targets verbatim).
		if version != ConfigVersion && version != legacyConfigVersion {
			continue
		}
		if length < 8 || length != 8+int(binary.BigEndian.Uint16(entry[6:8])) {
			continue
		}
		cfg, err := parseConfigContents(entry)
		if err != nil {
			continue
		}
		out = append(out, ConfigEntry{Version: version, Contents: cfg})
	}
	if len(out) == 0 {
		return nil, errors.New("no usable key config")
	}
	return out, nil
}

// parseConfigContents decodes one ObliviousDoHConfigContents and validates
// that its HPKE suite is supported.
func parseConfigContents(b []byte) (Config, error) {
	if len(b) < 8 {
		return Config{}, errors.New("config contents too short")
	}
	pkLen := int(binary.BigEndian.Uint16(b[6:8]))
	if len(b) < 8+pkLen || pkLen == 0 {
		return Config{}, errors.New("truncated config public key")
	}
	cfg := Config{
		KEMID:     binary.BigEndian.Uint16(b[0:2]),
		KDFID:     binary.BigEndian.Uint16(b[2:4]),
		AEADID:    binary.BigEndian.Uint16(b[4:6]),
		PublicKey: append([]byte(nil), b[8:8+pkLen]...),
	}
	// Reject suites this build cannot execute — the caller skips the entry.
	if _, _, err := suite(cfg.KEMID, cfg.KDFID, cfg.AEADID); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// NewKeyPair generates a Target key pair with the default RFC 9230 §9 suite.
func NewKeyPair() (*KeyPair, error) {
	seed := make([]byte, keySeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, fmt.Errorf("generate key seed: %w", err)
	}
	return NewKeyPairFromSeed(DefaultKEMID, DefaultKDFID, DefaultAEADID, seed)
}

// NewKeyPairFromSeed derives a Target key pair deterministically from seed
// material.  The derivation mirrors cloudflare/odoh-go's HPKE private-key
// derivation (LabeledExtract("dkp_prk") + LabeledExpand("sk") over the KEM
// suite id) so the same seed hex yields the same key pair on ZJDNS and
// odoh-go-based servers (routedns key-seed compatibility).  The seed never
// crosses the wire — peers only observe the derived public key.
func NewKeyPairFromSeed(kemID, kdfID, aeadID uint16, seed []byte) (*KeyPair, error) {
	if len(seed) == 0 {
		return nil, errors.New("empty key seed")
	}
	s, scheme, err := suite(kemID, kdfID, aeadID)
	if err != nil {
		return nil, err
	}
	kdf := hpke.KDF(kdfID)
	kemSuiteID := append([]byte("KEM"), byte(kemID>>8), byte(kemID)) //nolint:gosec // G115: deliberate high/low byte split of the uint16 KEM id
	labeledIKM := make([]byte, 0, len("HPKE-v1")+len(kemSuiteID)+len("dkp_prk")+len(seed))
	labeledIKM = append(labeledIKM, "HPKE-v1"...)
	labeledIKM = append(labeledIKM, kemSuiteID...)
	labeledIKM = append(labeledIKM, "dkp_prk"...)
	labeledIKM = append(labeledIKM, seed...)
	prk := kdf.Extract(labeledIKM, nil)
	n := scheme.PrivateKeySize()
	labeledInfo := binary.BigEndian.AppendUint16(nil, uint16(n)) //nolint:gosec // G115: Nsk ≤ 255 bytes for every supported KEM
	labeledInfo = append(labeledInfo, "HPKE-v1"...)
	labeledInfo = append(labeledInfo, kemSuiteID...)
	labeledInfo = append(labeledInfo, "sk"...)
	sk, err := scheme.UnmarshalBinaryPrivateKey(kdf.Expand(prk, labeledInfo, uint(n)))
	if err != nil {
		return nil, fmt.Errorf("derive private key: %w", err)
	}
	pk, err := sk.Public().MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("marshal public key: %w", err)
	}
	cfg := Config{KEMID: kemID, KDFID: kdfID, AEADID: aeadID, PublicKey: pk}
	return &KeyPair{cfg: cfg, keyID: cfg.KeyID(), suite: s, scheme: scheme, sk: sk}, nil
}

// Config returns the published ObliviousDoHConfigContents.
func (k *KeyPair) Config() Config { return k.cfg }

// KeyID returns the derived key identifier (cached — derived once).
func (k *KeyPair) KeyID() []byte { return k.keyID }

// Configs encodes a single-entry ObliviousDoHConfigs blob for serving at
// /.well-known/odohconfigs.
func (k *KeyPair) Configs() []byte {
	return MarshalConfigs([]ConfigEntry{{Version: ConfigVersion, Contents: k.cfg}})
}

// NewKeyRing builds a lookup ring from the given key pairs.  Duplicate key
// ids keep the first entry.
func NewKeyRing(pairs ...*KeyPair) *KeyRing {
	r := &KeyRing{byID: make(map[string]*KeyPair, len(pairs))}
	for _, p := range pairs {
		if p == nil {
			continue
		}
		id := string(p.keyID)
		if _, ok := r.byID[id]; !ok {
			r.byID[id] = p
		}
	}
	return r
}

// Lookup finds the key pair for a query's key_id; nil when unknown —
// the caller answers 401 (RFC 9230 §8).  map[string] lookups on a
// string-bytes conversion do not allocate.
func (r *KeyRing) Lookup(keyID []byte) *KeyPair {
	if r == nil {
		return nil
	}
	return r.byID[string(keyID)]
}
