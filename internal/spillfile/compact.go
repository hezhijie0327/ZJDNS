// Compaction: rebuilding the spill file in place while preserving live
// (stale-servable) records.

package spillfile

import (
	"encoding/binary"
	"fmt"
	"maps"
	"os"
	"slices"
	"zjdns/internal/log"
)

// renameFile and openStoreFile are test seams for the platform-dependent
// rename/reopen failure paths (a macOS rename over an open file cannot
// fail, so the Windows double-failure branch is unreachable in-process).
var (
	renameFile    = os.Rename
	openStoreFile = os.OpenFile
)

// Compact rewrites the file keeping exactly the records for which keep
// returns true, atomically (temp + rename).  The merge folds the tail region
// into the sorted region, deduplicates (newest ts wins; the tail record wins
// ts ties — it was appended later), and rebuilds the sparse index.  Keep is
// called without any lock held, but must not call back into the store.
// Records are visited in key order.
//
// Locking: wmu is held for the whole rewrite (a concurrent Put appending to
// the old tail after the metadata snapshot would lose its record at the
// swap), but the metadata snapshot releases mu — block reads, the keep
// filter and the rewrite run WITHOUT the metadata lock, so spill reads
// (Get/Indexed) proceed throughout.
func (s *Store) Compact(keep func(key string, ts int64, ttl int) bool) error {
	if s.closed.Load() {
		return os.ErrClosed
	}
	s.wmu.Lock()
	defer s.wmu.Unlock()

	// Snapshot metadata and the file handle, then release mu for the bulk
	// work.  sparse is immutable between compacts (replaced, never mutated
	// in place), so the slice header is a stable snapshot.
	s.mu.Lock()
	tailSnapshot := make(map[string]tailEntry, len(s.tailMap))
	maps.Copy(tailSnapshot, s.tailMap)
	sparseSnapshot := s.sparse
	oldRef := s.fref.Load()
	recordBudget := len(s.tailMap) + s.sortedRecordCount()
	s.mu.Unlock()

	// Pass 1: collect metadata for every live record (no wire bytes — the
	// old file is read per-record during the write pass, keeping the
	// transient memory at O(records) headers instead of O(payload)).
	type meta struct {
		key       string
		ts        int64
		ttl       int
		validated bool
		wireOff   int64
		wireLen   int32
	}
	metas := make([]meta, 0, recordBudget)
	for k, te := range tailSnapshot {
		if te.deleted {
			continue
		}
		metas = append(metas, meta{key: k, ts: te.ts, ttl: te.ttl, validated: te.validated, wireOff: te.wireOff, wireLen: te.wireLen})
	}
	for _, blk := range sparseSnapshot {
		buf := make([]byte, blk.blockEnd-blk.blockStart)
		if _, err := oldRef.f.ReadAt(buf, blk.blockStart); err != nil {
			// A whole sparse block is unreadable (bad sector, truncated file):
			// every record it held vanishes from the rewrite.  That must be
			// visible — a silent shrink of the persisted set is exactly the
			// spill-persistence failure mode the log contract forbids.
			log.Warnf("STATE: compact block read failed — dropping its records: block=%d-%d: %v", blk.blockStart, blk.blockEnd, err)
			continue
		}
		scanBlock(blk.blockStart, buf, func(key string, ts int64, ttl int, validated bool, wireOff int64, wireLen int) bool {
			if _, inTail := tailSnapshot[key]; inTail {
				return true // superseded by a tail entry, or tombstoned
			}
			metas = append(metas, meta{key: key, ts: ts, ttl: ttl, validated: validated, wireOff: wireOff, wireLen: int32(wireLen)}) //nolint:gosec // G115: wire length bounded by maxWireLen
			return true
		})
	}

	// Pass 2: filter with keep, dedup by key, sort by key.
	byKey := make(map[string]meta, len(metas))
	for _, m := range metas {
		if !keep(m.key, m.ts, m.ttl) {
			continue
		}
		if old, dup := byKey[m.key]; !dup || m.ts > old.ts || (m.ts == old.ts && m.wireOff > old.wireOff) {
			byKey[m.key] = m
		}
	}
	keys := slices.Sorted(maps.Keys(byKey))

	// Pass 3: write the new file, key-sorted in blocks.
	tmp := s.path + ".tmp"
	//nolint:gosec // G304: path from trusted config
	tf, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_RDWR, stateFilePerm)
	if err == nil {
		// O_TRUNC keeps an existing .tmp's old mode — a 0644 leftover from a
		// pre-fix crash would rename wide-open over the state file.  A chmod
		// failure fails the compaction (retried next tick) instead of
		// renaming the stale mode in: the failure is recoverable, the
		// widened state file is not.
		if chErr := os.Chmod(tmp, stateFilePerm); chErr != nil {
			_ = tf.Close()
			return fmt.Errorf("tmp chmod: %w", chErr)
		}
	}
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp) }() // no-op after a successful rename

	// Placeholder header written first — the records must not be clobbered
	// when the final sortedEnd/blockCount are patched in below.
	hdr := make([]byte, headerLen)
	if _, err := tf.Write(hdr); err != nil {
		// _ = error: best-effort close on an error path already
		// returning a richer error.
		_ = tf.Close()
		return err
	}

	newSparse := make([]sparseEntry, 0, (len(keys)+blockRecords-1)/blockRecords)
	tail := int64(headerLen)
	blockStart := tail
	var firstKey string
	records := 0
	droppedRecords := 0
	// dropped=true when the record was unreadable — skipped, not an error.
	writeRec := func(m meta) (dropped bool, err error) {
		wire := make([]byte, m.wireLen)
		if _, err := oldRef.f.ReadAt(wire, m.wireOff); err != nil {
			droppedRecords++
			return true, nil //nolint:nilerr // unreadable record — drop it
		}
		rec := recordBytes(m.key, m.ts, m.ttl, m.validated, wire)
		if _, err := tf.Write(rec); err != nil {
			return false, err
		}
		if records == 0 {
			blockStart = tail
			firstKey = m.key
		}
		records++
		if records == blockRecords {
			newSparse = append(newSparse, sparseEntry{firstKey: firstKey, blockStart: blockStart, blockEnd: tail + int64(len(rec)), records: blockRecords})
			records = 0
		}
		tail += int64(len(rec))
		return false, nil
	}
	for _, k := range keys {
		if _, err := writeRec(byKey[k]); err != nil {
			// _ = error: best-effort close on an error path already
			// returning a richer error.
			_ = tf.Close()
			return err
		}
	}
	if records > 0 {
		newSparse = append(newSparse, sparseEntry{firstKey: firstKey, blockStart: blockStart, blockEnd: tail, records: int32(records)})
	}
	if droppedRecords > 0 {
		// Same silent-shrink-of-the-persisted-set failure mode the
		// block-granularity path warns about below — one line for the batch.
		log.Warnf("STATE: compaction dropped %d unreadable records", droppedRecords)
	}

	// Patch the placeholder header: sortedEnd == EOF (the tail region is
	// empty after a merge).
	copy(hdr, Magic)
	hdr[len(Magic)] = Version
	binary.BigEndian.PutUint64(hdr[len(Magic)+1:], uint64(tail))             //nolint:gosec // G115: file offsets fit uint64
	binary.BigEndian.PutUint32(hdr[len(Magic)+1+8:], uint32(len(newSparse))) //nolint:gosec // G115: block count bounded by file records
	if _, err := tf.WriteAt(hdr, 0); err != nil {
		// _ = error: best-effort close on an error path already
		// returning a richer error.
		_ = tf.Close()
		return err
	}
	if err := tf.Sync(); err != nil {
		// _ = error: best-effort close on an error path already
		// returning a richer error.
		_ = tf.Close()
		return err
	}
	if err := tf.Close(); err != nil {
		return err
	}
	// POSIX renames over an open file fine — readers still holding oldRef
	// keep reading the renamed-away inode, whose kept records are identical,
	// so no read ever observes a closed handle.  Windows cannot; there the
	// rename fails and the retry below closes the old handle first (those
	// readers self-heal to a miss — internal/poll blocks fd reuse).
	if err := renameFile(tmp, s.path); err != nil {
		_ = oldRef.f.Close()
		if err := renameFile(tmp, s.path); err != nil {
			// Reopen the original file so the store stays usable after a
			// failed rename (the tmp file is removed by the deferred
			// cleanup).  When the reopen fails too, the only handle left
			// is the CLOSED oldRef — refuse further compaction exactly as
			// swapFile does: run against the closed handle, it would
			// rewrite the file empty.
			nf, openErr := openStoreFile(s.path, os.O_RDWR, stateFilePerm) //nolint:gosec // G304: path from trusted config
			if openErr == nil {
				s.mu.Lock()
				s.fref.Store(&fileRef{f: nf})
				s.mu.Unlock()
			} else {
				s.closed.Store(true)
			}
			return err
		}
	}

	retired, err := s.swapFile(newSparse, tail, oldRef)
	if err != nil {
		return err
	}
	if retired != nil {
		_ = retired.f.Close()
	}
	s.resetMisses()
	return nil
}

// swapFile reopens the compacted file under its final name and publishes
// the new layout, returning the handle the swap retired — its
// one-generation grace has elapsed, the caller closes it.  When the reopen
// fails, the compacted file is in place but the handle still held is the
// renamed-away inode: appends to it would succeed and vanish at restart, so
// it is closed — Put then fails with os.ErrClosed and reads miss — and the
// store refuses further compaction: run against the closed handle, it would
// rewrite the file empty.
func (s *Store) swapFile(newSparse []sparseEntry, tail int64, oldRef *fileRef) (*fileRef, error) {
	nf, err := os.OpenFile(s.path, os.O_RDWR, stateFilePerm) //nolint:gosec // G304: path from trusted config
	if err != nil {
		_ = oldRef.f.Close()
		s.closed.Store(true)
		return nil, err
	}
	s.mu.Lock()
	s.fref.Store(&fileRef{f: nf})
	s.sparse = newSparse
	s.tailMap = make(map[string]tailEntry)
	s.sortedEnd = tail
	s.tail = tail
	s.gen++
	retired := s.retired
	s.retired = oldRef // one-generation grace — see the retired field comment
	s.mu.Unlock()
	return retired, nil
}
