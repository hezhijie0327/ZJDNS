// The legacy file store persists the DNSCrypt provider identity and cert
// windows to a file; the namespace store persists the same state as one
// record of the unified multi-namespace state file.
package dnscrypt

import (
	"encoding/binary"
	"errors"
	"os"
	"zjdns/internal/log"
	"zjdns/internal/statestore"
)

// FileStore persists the DNSCrypt identity + cert windows to a single small
// file (identity 96B + windows blob).  Written once per cert rotation,
// loaded once at startup — no atomicity needed beyond WriteFile semantics.
type FileStore struct {
	path string
}

// NamespaceStore persists the DNSCrypt identity + cert windows as one
// record (statestore.NamespaceDNSCrypt / DNSCryptStateKey) of the unified
// multi-namespace state file.  The record wire keeps the two blobs
// contiguous — identity (96 B) followed by the windows blob; the ts is the
// write time and the ttl carries no expiry semantics (windows self-expire
// via NotAfter).  Written once per cert rotation — a synchronous Put is
// fine.
type NamespaceStore struct {
	ns *statestore.Namespace
}

// dnscryptIdentityLen is the persisted identity size: [0:64] Ed25519 sk,
// [64:96] pk (see encodeIdentity).
const dnscryptIdentityLen = 96

// NewFileStore creates a FileStore writing to path.  An empty path disables
// persistence — the identity and cert windows are re-minted on every restart
// and no file is created, matching the cache/latency/delegation stores'
// empty-state_file semantics.
func NewFileStore(path string) *FileStore {
	return &FileStore{path: path}
}

// LoadDNSCryptState returns the persisted identity and windows blobs.
// Returns (nil, nil, nil) when persistence is disabled or no state file
// exists yet.
func (s *FileStore) LoadDNSCryptState() (identity, windows []byte, err error) {
	if s.path == "" {
		return nil, nil, nil // persistence disabled — start fresh
	}
	data, err := os.ReadFile(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, nil
		}
		return nil, nil, err
	}
	// Layout: [1B ver][96B identity][2B windows_len][windows]
	if len(data) < 1+96+2 || data[0] != stateLayoutVersion {
		return nil, nil, errors.New("dnscryptstate: corrupt state file")
	}
	identity = data[1:97]
	wlen := int(binary.BigEndian.Uint16(data[97:99]))
	if len(data) != 99+wlen {
		return nil, nil, errors.New("dnscryptstate: corrupt state file (length mismatch)")
	}
	return identity, data[99:], nil
}

// SaveDNSCryptState writes the identity and windows blobs to the state file.
// No-op when persistence is disabled.
func (s *FileStore) SaveDNSCryptState(identity, windows []byte) error {
	if s.path == "" {
		return nil // persistence disabled
	}
	if len(identity) != dnscryptIdentityLen {
		return errors.New("dnscryptstate: identity must be 96 bytes")
	}
	buf := make([]byte, 0, 99+len(windows))
	buf = append(buf, stateLayoutVersion)
	buf = append(buf, identity...)
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(windows))) //nolint:gosec // G115: windows blob is a few hundred bytes
	buf = append(buf, lenBuf[:]...)
	buf = append(buf, windows...)
	return os.WriteFile(s.path, buf, 0o600)
}

// NewNamespaceStore returns a StateStore persisting into the unified
// multi-namespace state file's dnscrypt namespace.  A nil namespace disables
// persistence — matching FileStore's empty-path semantics.
func NewNamespaceStore(ns *statestore.Namespace) *NamespaceStore {
	return &NamespaceStore{ns: ns}
}

// LoadDNSCryptState returns the persisted identity and windows blobs.
// Returns (nil, nil, nil) when persistence is disabled or no state record
// exists yet.
func (s *NamespaceStore) LoadDNSCryptState() (identity, windows []byte, err error) {
	if s.ns == nil {
		return nil, nil, nil // persistence disabled — start fresh
	}
	_, _, _, wire, ok := s.ns.Get(statestore.DNSCryptStateKey)
	if !ok {
		return nil, nil, nil
	}
	if len(wire) < dnscryptIdentityLen {
		return nil, nil, errors.New("dnscryptstate: corrupt state record")
	}
	return wire[:dnscryptIdentityLen], wire[dnscryptIdentityLen:], nil
}

// SaveDNSCryptState stores the identity and windows blobs as one record.
// No-op when persistence is disabled.
func (s *NamespaceStore) SaveDNSCryptState(identity, windows []byte) error {
	if s.ns == nil {
		return nil // persistence disabled
	}
	if len(identity) != dnscryptIdentityLen {
		return errors.New("dnscryptstate: identity must be 96 bytes")
	}
	wire := make([]byte, 0, dnscryptIdentityLen+len(windows))
	wire = append(wire, identity...)
	wire = append(wire, windows...)
	return s.ns.Put(statestore.DNSCryptStateKey, log.NowUnix(), 0, false, wire)
}
