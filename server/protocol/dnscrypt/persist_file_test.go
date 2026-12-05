package dnscrypt

import (
	"bytes"
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"time"
	"zjdns/internal/statestore"
)

func TestSaveLoadRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.bin")
	s := NewFileStore(path)

	identity := bytes.Repeat([]byte{0xAB}, 96)
	windows := []byte{0x01, 0x02, 0x03, 0x04, 0x05}

	if err := s.SaveDNSCryptState(identity, windows); err != nil {
		t.Fatalf("Save: %v", err)
	}

	gotID, gotWin, err := s.LoadDNSCryptState()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !bytes.Equal(gotID, identity) {
		t.Error("identity mismatch after round-trip")
	}
	if !bytes.Equal(gotWin, windows) {
		t.Error("windows mismatch after round-trip")
	}
}

func TestLoadMissingFile(t *testing.T) {
	s := NewFileStore(filepath.Join(t.TempDir(), "nonexistent.bin"))
	id, win, err := s.LoadDNSCryptState()
	if err != nil {
		t.Fatalf("Load missing file: %v", err)
	}
	if id != nil || win != nil {
		t.Error("missing file should return nil, nil")
	}
}

func TestLoadCorrupt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.bin")
	s := NewFileStore(path)

	// Wrong version byte.
	if err := s.SaveDNSCryptState(bytes.Repeat([]byte{1}, 96), nil); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path) //nolint:gosec // G304: test temp file
	data[0] = 99
	if err := os.WriteFile(path, data, 0o600); err != nil { //nolint:gosec // G703: test temp file
		t.Fatal(err)
	}
	if _, _, err := s.LoadDNSCryptState(); err == nil {
		t.Error("corrupt version byte should error")
	}

	// Wrong identity length on save.
	if err := s.SaveDNSCryptState(make([]byte, 95), nil); err == nil {
		t.Error("short identity should error")
	}
}

// unifiedStore opens a unified statestore in a temp dir; cleanup closes the
// shared store (the parent of every namespace handed out below).
func unifiedStore(t *testing.T) *statestore.Store {
	t.Helper()
	store, err := statestore.Open(filepath.Join(t.TempDir(), "zjdns.state"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = store.Close(ctx)
	})
	return store
}

// TestNamespaceStoreRoundTrip verifies identity + windows survive a save/load
// cycle through the unified state file record.
func TestNamespaceStoreRoundTrip(t *testing.T) {
	store := unifiedStore(t)
	ns, err := store.Namespace(statestore.NamespaceDNSCrypt)
	if err != nil {
		t.Fatal(err)
	}
	s := NewNamespaceStore(ns)

	identity := bytes.Repeat([]byte{0xAB}, 96)
	windows := []byte{0x01, 0x02, 0x03, 0x04, 0x05}

	if err := s.SaveDNSCryptState(identity, windows); err != nil {
		t.Fatalf("Save: %v", err)
	}

	gotID, gotWin, err := s.LoadDNSCryptState()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !bytes.Equal(gotID, identity) {
		t.Error("identity mismatch after round-trip")
	}
	if !bytes.Equal(gotWin, windows) {
		t.Error("windows mismatch after round-trip")
	}
}

// TestNamespaceStoreMissingRecord mirrors the legacy no-file semantics: a
// store without a dnscrypt/state record starts fresh.
func TestNamespaceStoreMissingRecord(t *testing.T) {
	store := unifiedStore(t)
	ns, err := store.Namespace(statestore.NamespaceDNSCrypt)
	if err != nil {
		t.Fatal(err)
	}
	id, win, err := NewNamespaceStore(ns).LoadDNSCryptState()
	if err != nil {
		t.Fatalf("Load missing record: %v", err)
	}
	if id != nil || win != nil {
		t.Error("missing record should return nil, nil")
	}
}

// TestNamespaceStoreCorrupt verifies a short identity blob in the record
// degrades to an error instead of a partial key, and a short identity is
// rejected on save.
func TestNamespaceStoreCorrupt(t *testing.T) {
	store := unifiedStore(t)
	ns, err := store.Namespace(statestore.NamespaceDNSCrypt)
	if err != nil {
		t.Fatal(err)
	}
	s := NewNamespaceStore(ns)
	if err := ns.Put(statestore.DNSCryptStateKey, 1, 0, false, []byte{0x01, 0x02}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.LoadDNSCryptState(); err == nil {
		t.Error("short state record should error")
	}
	if err := s.SaveDNSCryptState(make([]byte, 95), nil); err == nil {
		t.Error("short identity should error")
	}
}

// TestNamespaceStoreImportLegacy verifies the legacy state file layout
// ([1B ver][96B identity][2B len][windows]) imports into the unified record
// and loads back through the namespace store.
func TestNamespaceStoreImportLegacy(t *testing.T) {
	store := unifiedStore(t)

	legacyPath := filepath.Join(t.TempDir(), "certificate.dnscrypt.state_file")
	identity := bytes.Repeat([]byte{0xCD}, 96)
	windows := []byte{0x01, 0x02, 0x03}
	buf := []byte{stateLayoutVersion}
	buf = append(buf, identity...)
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(windows))) //nolint:gosec // G115: test blob is tiny
	buf = append(buf, lenBuf[:]...)
	buf = append(buf, windows...)
	if err := os.WriteFile(legacyPath, buf, 0o600); err != nil { //nolint:gosec // G703: test temp file
		t.Fatal(err)
	}

	imported, err := statestore.ImportDNSCryptState(store, legacyPath)
	if err != nil {
		t.Fatal(err)
	}
	if !imported {
		t.Fatal("legacy file not imported")
	}
	ns, err := store.Namespace(statestore.NamespaceDNSCrypt)
	if err != nil {
		t.Fatal(err)
	}
	gotID, gotWin, err := NewNamespaceStore(ns).LoadDNSCryptState()
	if err != nil {
		t.Fatalf("Load after import: %v", err)
	}
	if !bytes.Equal(gotID, identity) {
		t.Error("identity mismatch after import")
	}
	if !bytes.Equal(gotWin, windows) {
		t.Error("windows mismatch after import")
	}
}
