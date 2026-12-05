package statestore

import (
	"bytes"
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
	"zjdns/internal/spillfile"
)

func tmpPath(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "state.bin")
}

func openStore(t *testing.T, path string) *Store {
	t.Helper()
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func mustNamespace(t *testing.T, st *Store, name string) *Namespace {
	t.Helper()
	ns, err := st.Namespace(name)
	if err != nil {
		t.Fatal(err)
	}
	return ns
}

// closeStore registers a cleanup that drains and closes st when the test ends.
func closeStore(t *testing.T, st *Store) {
	t.Cleanup(func() { _ = st.Close(context.Background()) })
}

// TestNamespaceIsolation: identical module keys in two namespaces stay
// independent and invisible to each other's views.
func TestNamespaceIsolation(t *testing.T) {
	st := openStore(t, tmpPath(t))
	defer closeStore(t, st)
	nsA := mustNamespace(t, st, "alpha")
	nsB := mustNamespace(t, st, "beta")

	if err := nsA.Put("k", 100, 10, true, []byte("value-A")); err != nil {
		t.Fatal(err)
	}
	if err := nsB.Put("k", 200, 20, false, []byte("value-B")); err != nil {
		t.Fatal(err)
	}

	ts, ttl, validated, wire, ok := nsA.Get("k")
	if !ok || ts != 100 || ttl != 10 || !validated || string(wire) != "value-A" {
		t.Fatalf("A.Get(k) wrong: ok=%t ts=%d ttl=%d validated=%t wire=%q", ok, ts, ttl, validated, wire)
	}
	ts, ttl, validated, wire, ok = nsB.Get("k")
	if !ok || ts != 200 || ttl != 20 || validated || string(wire) != "value-B" {
		t.Fatalf("B.Get(k) wrong: ok=%t ts=%d ttl=%d validated=%t wire=%q", ok, ts, ttl, validated, wire)
	}

	entriesA := nsA.Entries()
	if len(entriesA) != 1 || entriesA[0].Key != "k" {
		t.Fatalf("A.Entries = %+v, want one entry keyed %q", entriesA, "k")
	}
	entriesB := nsB.Entries()
	if len(entriesB) != 1 || entriesB[0].Key != "k" {
		t.Fatalf("B.Entries = %+v, want one entry keyed %q", entriesB, "k")
	}
	if got := st.Len(); got != 2 {
		t.Fatalf("Len = %d, want 2 (one record per namespace)", got)
	}
}

// TestKeysContainingSeparator: module keys may contain nsSep bytes (cache
// keys do) — the first separator splits the stored key, so round-trips and
// compaction keep them intact.
func TestKeysContainingSeparator(t *testing.T) {
	st := openStore(t, tmpPath(t))
	defer closeStore(t, st)
	ns := mustNamespace(t, st, "cache")

	key := "example.com.\x001\x001\x00\x0016"
	if err := ns.Put(key, 1700000000, 300, true, []byte("wire")); err != nil {
		t.Fatal(err)
	}
	if _, _, _, wire, ok := ns.Get(key); !ok || string(wire) != "wire" {
		t.Fatalf("Get with separator key failed: ok=%t wire=%q", ok, wire)
	}

	// Compact must hand the callback the unmodified module key.
	var seenNS, seenKey string
	if err := st.Compact(func(ns, key string, _ int64, _ int) bool {
		seenNS, seenKey = ns, key
		return true
	}); err != nil {
		t.Fatal(err)
	}
	if seenNS != "cache" || seenKey != key {
		t.Fatalf("Compact keep saw ns=%q key=%q, want %q / %q", seenNS, seenKey, "cache", key)
	}
	if _, _, _, wire, ok := ns.Get(key); !ok || string(wire) != "wire" {
		t.Fatal("separator key lost after compact")
	}
}

// TestPersistRoundTrip: records survive Close + reopen and Warm hands them
// back coldest-first.
func TestPersistRoundTrip(t *testing.T) {
	path := tmpPath(t)
	st := openStore(t, path)
	ns := mustNamespace(t, st, "cache")
	for i := range 3 {
		if err := ns.Put(testKey(i), int64(1700000000+i), 300+i, i%2 == 0, testWire(i)); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.Close(t.Context()); err != nil {
		t.Fatal(err)
	}

	st2 := openStore(t, path)
	defer closeStore(t, st2)
	ns2 := mustNamespace(t, st2, "cache")
	warmed, live := ns2.Warm(10, func(int64, int) bool { return true })
	if live != 3 || len(warmed) != 3 {
		t.Fatalf("Warm = %d entries (live %d), want 3/3", len(warmed), live)
	}
	for i, w := range warmed { // coldest-first: ts ascending
		if w.Ts != int64(1700000000+i) || !bytes.Equal(w.Wire, testWire(i)) {
			t.Fatalf("Warm[%d] wrong: ts=%d wire=%q", i, w.Ts, w.Wire)
		}
	}
	for i := range 3 {
		ts, ttl, validated, wire, ok := ns2.Get(testKey(i))
		if !ok || ts != int64(1700000000+i) || ttl != 300+i || validated != (i%2 == 0) || !bytes.Equal(wire, testWire(i)) {
			t.Fatalf("Get(%s) wrong after reopen: ok=%t ts=%d ttl=%d validated=%t wire=%q", testKey(i), ok, ts, ttl, validated, wire)
		}
	}
}

// TestAsyncWriterDrain: an enqueued write lands on disk once Close drains
// the shared writer.
func TestAsyncWriterDrain(t *testing.T) {
	path := tmpPath(t)
	st := openStore(t, path)
	ns := mustNamespace(t, st, "latency")
	w := ns.AsyncWriter()
	if !w.Enqueue("10.0.0.1", 500, 0, false, []byte("latwire")) {
		t.Fatal("Enqueue dropped on an empty queue")
	}
	if w.Dropped() != 0 {
		t.Fatalf("Dropped = %d, want 0", w.Dropped())
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := st.Close(ctx); err != nil {
		t.Fatal(err)
	}

	st2 := openStore(t, path)
	defer closeStore(t, st2)
	ts, _, _, wire, ok := mustNamespace(t, st2, "latency").Get("10.0.0.1")
	if !ok || ts != 500 || string(wire) != "latwire" {
		t.Fatalf("async write lost: ok=%t ts=%d wire=%q", ok, ts, wire)
	}
}

// TestDeleteTombstoneAndCompact: a deleted key is hidden immediately, its
// tombstone hides the sorted copy, and a compact physically shrinks the
// file.
func TestDeleteTombstoneAndCompact(t *testing.T) {
	path := tmpPath(t)
	st := openStore(t, path)
	defer closeStore(t, st)
	ns := mustNamespace(t, st, "cache")
	if err := ns.Put("keep", 100, 10, false, []byte("k")); err != nil {
		t.Fatal(err)
	}
	if err := ns.Put("drop", 100, 10, false, []byte("d")); err != nil {
		t.Fatal(err)
	}
	// Merge into the sorted region so the delete exercises the tombstone.
	if err := st.Compact(func(string, string, int64, int) bool { return true }); err != nil {
		t.Fatal(err)
	}

	ns.Delete("drop")
	if _, _, _, _, ok := ns.Get("drop"); ok {
		t.Fatal("deleted key served")
	}
	if _, _, _, _, ok := ns.Get("keep"); !ok {
		t.Fatal("kept key lost")
	}
	if got := st.Len(); got != 1 {
		t.Fatalf("Len with tombstone = %d, want 1", got)
	}

	sizeBefore := fileSize(t, path)
	if err := st.Compact(func(ns, key string, _ int64, _ int) bool {
		return ns == "cache" && key == "keep"
	}); err != nil {
		t.Fatal(err)
	}
	if got := st.Len(); got != 1 {
		t.Fatalf("Len after compact = %d, want 1", got)
	}
	if _, _, _, _, ok := ns.Get("drop"); ok {
		t.Fatal("deleted key resurrected by compact")
	}
	if sizeAfter := fileSize(t, path); sizeAfter >= sizeBefore {
		t.Fatalf("file did not shrink: before=%d after=%d", sizeBefore, sizeAfter)
	}
}

// TestImportV2: a legacy spillfile v2 store is re-put under one namespace
// and fully readable from the namespace view; the legacy file is untouched.
func TestImportV2(t *testing.T) {
	legacyPath := filepath.Join(t.TempDir(), "legacy.spill")
	legacy, err := spillfile.Create(legacyPath)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		if err := legacy.Put(testKey(i), int64(1700000000+i), 300, i%2 == 0, testWire(i)); err != nil {
			t.Fatal(err)
		}
	}
	if err := legacy.Close(); err != nil {
		t.Fatal(err)
	}

	st := openStore(t, tmpPath(t))
	defer closeStore(t, st)
	imported, err := ImportV2(st, NamespaceCache, legacyPath)
	if err != nil {
		t.Fatal(err)
	}
	if imported != 3 {
		t.Fatalf("ImportV2 = %d, want 3", imported)
	}

	ns := mustNamespace(t, st, NamespaceCache)
	if got := len(ns.Entries()); got != 3 {
		t.Fatalf("Entries = %d, want 3", got)
	}
	for i := range 3 {
		ts, ttl, validated, wire, ok := ns.Get(testKey(i))
		if !ok || ts != int64(1700000000+i) || ttl != 300 || validated != (i%2 == 0) || !bytes.Equal(wire, testWire(i)) {
			t.Fatalf("imported record %d wrong: ok=%t ts=%d ttl=%d validated=%t wire=%q", i, ok, ts, ttl, validated, wire)
		}
	}
	// Caller-owned rename (documented contract) — the file is still there.
	if _, err := os.Stat(legacyPath); err != nil {
		t.Fatalf("legacy file disturbed: %v", err)
	}
}

// TestImportDNSCryptState: the legacy identity file becomes one record; a
// missing legacy file is a clean not-imported, a corrupt one an error.
func TestImportDNSCryptState(t *testing.T) {
	dir := t.TempDir()

	// No file yet — nothing to import, no error.
	st := openStore(t, filepath.Join(dir, "s1.bin"))
	imported, err := ImportDNSCryptState(st, filepath.Join(dir, "absent.bin"))
	if err != nil || imported {
		t.Fatalf("absent file: imported=%t err=%v, want false/nil", imported, err)
	}
	_ = st.Close(t.Context())

	// A well-formed legacy file.
	legacyPath := filepath.Join(dir, "zjdns.dnscrypt")
	identity := bytes.Repeat([]byte{0x42}, dnscryptLegacyIdentityLen)
	windows := []byte("windows-blob")
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(windows))) //nolint:gosec // G115: windows blob is a few hundred bytes
	buf := append([]byte{dnscryptLegacyVersion}, identity...)
	buf = append(buf, lenBuf[:]...)
	buf = append(buf, windows...)
	if err := os.WriteFile(legacyPath, buf, 0o600); err != nil { //nolint:gosec // G306: test fixture
		t.Fatal(err)
	}
	st2 := openStore(t, filepath.Join(dir, "s2.bin"))
	defer closeStore(t, st2)
	imported, err = ImportDNSCryptState(st2, legacyPath)
	if err != nil || !imported {
		t.Fatalf("ImportDNSCryptState = (%t, %v), want (true, nil)", imported, err)
	}
	want := append(append([]byte{}, identity...), windows...)
	_, _, _, wire, ok := mustNamespace(t, st2, NamespaceDNSCrypt).Get(DNSCryptStateKey)
	if !ok || !bytes.Equal(wire, want) {
		t.Fatalf("dnscrypt record wrong: ok=%t wire=%q", ok, wire)
	}

	// Corrupt layout — error.
	corrupt := filepath.Join(dir, "corrupt.bin")
	if err := os.WriteFile(corrupt, []byte{dnscryptLegacyVersion, 0x01}, 0o600); err != nil { //nolint:gosec // G306: test fixture
		t.Fatal(err)
	}
	st3 := openStore(t, filepath.Join(dir, "s3.bin"))
	defer closeStore(t, st3)
	if _, err := ImportDNSCryptState(st3, corrupt); err == nil {
		t.Fatal("corrupt legacy file accepted")
	}
}

// TestNamespaceNameValidation: empty names and names containing the
// separator are rejected at construction.
func TestNamespaceNameValidation(t *testing.T) {
	st := openStore(t, tmpPath(t))
	defer closeStore(t, st)
	if _, err := st.Namespace(""); err == nil {
		t.Fatal("empty namespace name accepted")
	}
	if _, err := st.Namespace("bad\x00name"); err == nil {
		t.Fatal("separator in namespace name accepted")
	}
	ns, err := st.Namespace("ok")
	if err != nil || ns == nil {
		t.Fatalf("valid namespace rejected: ns=%v err=%v", ns, err)
	}
}

func testKey(i int) string {
	return "key-" + strconv.Itoa(i) + ".example."
}

func testWire(i int) []byte {
	return append(bytes.Repeat([]byte("w"), 100), strconv.Itoa(i)...)
}

func fileSize(t *testing.T, path string) int64 {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Size()
}

// TestWriterDrainKeepsWriterOpen verifies Writer.Drain lands every queued
// write WITHOUT closing the shared writer — later Enqueues stay valid (the
// unified-mode shutdown drains module-by-module before the owner's Close).
func TestWriterDrainKeepsWriterOpen(t *testing.T) {
	st := openStore(t, tmpPath(t))
	ns := mustNamespace(t, st, "cache")
	w := ns.AsyncWriter()
	for i := range 10 {
		if !w.Enqueue(strconv.Itoa(i), int64(100+i), 0, false, []byte("wire")) {
			t.Fatal("Enqueue dropped on an empty queue")
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	w.Drain(ctx)
	// The barrier guarantees the writes reached the store — visible via Get.
	ts, _, _, wire, ok := ns.Get("7")
	if !ok || ts != 107 || string(wire) != "wire" {
		t.Fatalf("drained write missing: ok=%t ts=%d", ok, ts)
	}
	// The writer is still open and usable.
	if !w.Enqueue("after-drain", 1, 0, false, []byte("x")) {
		t.Fatal("writer closed by Drain")
	}
	w.Drain(ctx)
	if _, _, _, _, ok := ns.Get("after-drain"); !ok {
		t.Fatal("post-drain write lost")
	}
	closeStore(t, st)
}

// TestNamespaceClear verifies Clear removes exactly the namespace's records
// (tombstones — other namespaces and their wires are untouched).
func TestNamespaceClear(t *testing.T) {
	st := openStore(t, tmpPath(t))
	defer closeStore(t, st)
	nsA := mustNamespace(t, st, "cache")
	nsB := mustNamespace(t, st, "latency")
	for _, k := range []string{"a", "b", "c"} {
		if err := nsA.Put(k, 1, 0, false, []byte("wireA")); err != nil {
			t.Fatal(err)
		}
	}
	if err := nsB.Put("10.0.0.1", 1, 0, false, []byte("wireB")); err != nil {
		t.Fatal(err)
	}
	if err := nsA.Clear(); err != nil {
		t.Fatal(err)
	}
	if got := len(nsA.Entries()); got != 0 {
		t.Fatalf("cache namespace after clear = %d records, want 0", got)
	}
	if _, _, _, wire, ok := nsB.Get("10.0.0.1"); !ok || string(wire) != "wireB" {
		t.Fatal("latency namespace record lost by cache Clear")
	}
	if _, _, _, _, ok := nsA.Get("a"); ok {
		t.Fatal("cleared record still served")
	}
}
