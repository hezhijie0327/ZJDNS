// Legacy state migration: imports the pre-unification per-module state
// files (spillfile v2 stores and the DNSCrypt identity file) into one
// statestore.  The caller renames each imported legacy file (e.g. a
// ".imported" suffix) afterwards — Import never deletes or rewrites the
// source, so a crash mid-migration loses nothing.
package statestore

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"zjdns/internal/log"
	"zjdns/internal/spillfile"
)

// Canonical namespace names for the migration wiring.
const (
	// NamespaceCache holds cache entries (keys as encoded by cacheKey.encode).
	NamespaceCache = "cache"
	// NamespaceLatency holds upstream latency samples.
	NamespaceLatency = "latency"
	// NamespaceDelegation holds zone-cut delegation snapshots.
	NamespaceDelegation = "delegation"
	// NamespaceDNSCrypt holds the DNSCrypt identity + cert windows blob.
	NamespaceDNSCrypt = "dnscrypt"
)

// DNSCryptStateKey is the single record key under NamespaceDNSCrypt.
const DNSCryptStateKey = "state"

// Legacy DNSCrypt state file layout (server/protocol/dnscrypt FileStore):
// [1B ver][96B identity][2B windows_len][windows].  The version byte must
// match the writer's layout gate.
const (
	dnscryptLegacyVersion     = 1
	dnscryptLegacyIdentityLen = 96
	dnscryptLegacyHeaderLen   = 1 + dnscryptLegacyIdentityLen + 2
)

// ImportV2 reads a legacy spillfile v2 store and re-puts every record under
// ns in dest.  Keys keep their module encoding — only the namespace prefix
// is added.  Returns the number of imported records; records whose wire is
// unreadable are skipped (counted in neither the return nor an error).  The
// legacy file is opened read-only and left in place for the caller to
// rename.
func ImportV2(dest *Store, ns, legacyPath string) (int, error) {
	view, err := dest.Namespace(ns)
	if err != nil {
		return 0, fmt.Errorf("statestore: namespace %q: %w", ns, err)
	}
	legacy, err := spillfile.Open(legacyPath)
	if err != nil {
		return 0, fmt.Errorf("statestore: open legacy %s: %w", legacyPath, err)
	}
	defer func() { _ = legacy.Close() }()

	imported := 0
	for _, e := range legacy.Entries() {
		// Entries carries offsets, not wires; Get re-derives the record —
		// O(1) transient memory, safe for multi-GB legacy files.
		_, _, _, wire, ok := legacy.Get(e.Key)
		if !ok {
			continue // vanished or unreadable — skip, not an error
		}
		if err := view.Put(e.Key, e.Ts, e.Ttl, e.Validated, wire); err != nil {
			return imported, fmt.Errorf("statestore: import %q from %s: %w", e.Key, legacyPath, err)
		}
		imported++
	}
	return imported, nil
}

// ImportDNSCryptState reads the legacy DNSCrypt identity file and stores it
// as one record (NamespaceDNSCrypt, DNSCryptStateKey).  The wire keeps the
// two blobs contiguous — identity (96 B) followed by the cert windows; the
// legacy 1B version and 2B length fields are dropped (identity length is
// fixed, windows length is len(wire)-96).  Returns false (not an error)
// when the legacy file does not exist yet.  The caller renames the legacy
// file afterwards.
func ImportDNSCryptState(dest *Store, legacyPath string) (bool, error) {
	data, err := os.ReadFile(legacyPath) //nolint:gosec // G304: path from trusted config
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("statestore: read legacy dnscrypt state: %w", err)
	}
	if len(data) < dnscryptLegacyHeaderLen || data[0] != dnscryptLegacyVersion {
		return false, errors.New("statestore: corrupt legacy dnscrypt state file")
	}
	wlen := int(binary.BigEndian.Uint16(data[dnscryptLegacyIdentityLen+1 : dnscryptLegacyHeaderLen]))
	if len(data) != dnscryptLegacyHeaderLen+wlen {
		return false, errors.New("statestore: corrupt legacy dnscrypt state file (length mismatch)")
	}
	view, err := dest.Namespace(NamespaceDNSCrypt)
	if err != nil {
		return false, fmt.Errorf("statestore: namespace %q: %w", NamespaceDNSCrypt, err)
	}
	// The 2B length field sits between the blobs in the legacy layout — copy
	// the two ranges to get identity||windows contiguous.
	wire := make([]byte, 0, dnscryptLegacyIdentityLen+wlen)
	wire = append(wire, data[1:dnscryptLegacyIdentityLen+1]...)
	wire = append(wire, data[dnscryptLegacyHeaderLen:dnscryptLegacyHeaderLen+wlen]...)
	// The legacy format carries no timestamp — stamp the import time; ttl is
	// meaningless for this record (0 = no expiry semantics at the store
	// level; consumers filter by their own windows).
	if err := view.Put(DNSCryptStateKey, log.NowUnix(), 0, false, wire); err != nil {
		return false, fmt.Errorf("statestore: import dnscrypt state: %w", err)
	}
	return true, nil
}
