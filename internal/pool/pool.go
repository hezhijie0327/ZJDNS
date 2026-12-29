// Package pool provides sync.Pool-based message and buffer pools.
package pool

import (
	"sync"

	"codeberg.org/miekg/dns"
)

// Message is a pooled allocator for dns.Msg values.
type Message struct {
	pool sync.Pool
}

// Buffer is a pooled allocator for byte slices.
type Buffer struct {
	pool sync.Pool
	size int
}

// UDPBufferSize is the EDNS0 UDP payload size for standard upstream queries per
// DNS Flag Day 2020: 1232 bytes avoids IP fragmentation on any path.
// RecursiveUDPBufferSize is the EDNS0 UDP payload size for recursive
// (root/TLD) queries per RFC 9715 §3.2 R5: min(MTU, 1400). Larger signed
// answers arrive TC'd and escalate to TCP (the transport Fallback middleware).
// SecureBufferSize is the default buffer pool size for TCP/DoT query framing.
const (
	UDPBufferSize          = 1232
	RecursiveUDPBufferSize = 1400
	SecureBufferSize       = 8192
	defaultBufferSize      = 256

	// wireBufferSize is the capacity class of the response-wire pool.
	// Deliberately distinct from every other pool class (packBufPool 1232,
	// DefaultBuffer 8192, packet tiers 512/1500/4096/16384) so Message.Put
	// can route a Data buffer back to its owning pool by capacity alone — no
	// ownership flags, no cross-pool contamination, no double-release window.
	wireBufferSize = 2048
)

// DefaultMessage is the package-level default message pool, shared across the
// entire server for maximum reuse.  Package-level globals are intentional here:
// a sync.Pool is mechanically a shared free-list; splitting it into per-package
// instances would fragment the pool and increase allocations.
var DefaultMessage = NewMessage()

// DefaultBuffer is the package-level default byte-slice pool.  See the
// DefaultMessage comment for the rationale behind global pools.
var DefaultBuffer = NewBuffer(SecureBufferSize, defaultBufferSize)

// wireBufPool backs AcquireWire: per-hit response-wire copies on the
// cache-hit fast path.  Buffers up to 2048 bytes come from the pool; larger
// responses allocate fresh and are GC'd on Put (cap mismatch) — response
// wires above 2 KB are rare (DNSKEY/RRSIG-heavy).
//
// The pool stores *[wireBufferSize]byte, not []byte: the array pointer IS
// the pooled currency, so AcquireWire slices it and ReleaseWire converts
// the returned buffer straight back (`(*[wireBufferSize]byte)(buf[:cap])` —
// legal because the capacity gate guarantees len >= wireBufferSize).
// Both directions box an existing pointer into an interface — zero heap
// traffic.  A slice-valued pool would need the release side to take the
// address of a local slice header, which escapes (a 24-byte allocation on
// every cache-hit serve).
var wireBufPool = sync.Pool{New: func() any { return new([wireBufferSize]byte) }}

// packBufPool reuses outbound query packing buffers.  Outbound DNS queries
// (header + question + EDNS) fit comfortably in UDPBufferSize (1232);
// msg.Pack reuses msg.Data's capacity, so pre-setting Data to a pooled
// buffer makes Pack allocation-free on the hot path — Message.Put zeroes
// Data, so without this pool every packed query allocated fresh.
// Array-pointer currency, same as wireBufPool (the release side converts
// the buffer back without boxing a fresh slice header).
var packBufPool = sync.Pool{New: func() any { return new([UDPBufferSize]byte) }}

// AcquireWire returns a byte slice of length n backed by the pooled 2048-byte
// class when n fits, a fresh allocation when n exceeds it, and nil for a
// negative n.  Buffers are NOT zeroed on release: the caller must overwrite
// the full [0,n) range (Pack or copy) before anyone reads it.
func AcquireWire(n int) []byte {
	if n < 0 {
		return nil
	}
	if n > wireBufferSize {
		return make([]byte, n)
	}
	arr := wireBufPool.Get().(*[wireBufferSize]byte)
	return arr[:n]
}

// ReleaseWire returns a buffer to the wire pool; only exact-class capacities
// are accepted (grown or foreign buffers are dropped to the GC).
//
// Ownership contract: capacity-class routing means ANY 2048-cap []byte handed
// over becomes pool property.  Callers therefore must not route reusable
// state-owned buffers through Msg.Data when the message reaches Put — detach
// Data first (see spoof_state.go unpackCandidate).  Every AcquireWire
// consumer fully overwrites the consumed range before the buffer is handed
// on (Pack writes [0,len) end to end, serve-path consumers copy exact-length
// wires), so a memset per released response (2 KB) was pure cost on the hot
// path.  New consumers MUST keep the write-full-range-before-read invariant,
// same as releasePacketBuf.
func ReleaseWire(buf []byte) {
	if cap(buf) == wireBufferSize {
		wireBufPool.Put((*[wireBufferSize]byte)(buf[:wireBufferSize]))
	}
}

// NewMessage creates a new Message.
func NewMessage() *Message {
	return &Message{
		pool: sync.Pool{
			New: func() any {
				return &dns.Msg{}
			},
		},
	}
}

// Get acquires a dns.Msg from the pool. The message is already zeroed by Put(),
// so callers that need a clean slate are covered; callers that pre-populate
// fields before use can rely on the zero state.
func (m *Message) Get() *dns.Msg {
	// New always returns *dns.Msg, so Get never yields nil or a foreign
	// type — the assertion cannot fail.
	return m.pool.Get().(*dns.Msg)
}

// Put returns a dns.Msg to the pool.
func (m *Message) Put(msg *dns.Msg) {
	if msg != nil {
		// Zeroing the entire Msg struct ensures that callers who capture slices
		// (Answer, Ns, Extra) before Put retain valid references — the backing
		// arrays are not zeroed, only the slice headers. Callers who depend on
		// this (e.g. recursive_helpers.go processAnswerWithDNSSEC) must not
		// mutate the captured slices after Put.
		// Route the packed wire back to the wire pool.  Every protocol writer
		// ends a response's life with this Put — the single universal choke
		// point for wire recycling.  Capacity-class routing (see
		// wireBufferSize) accepts only wire-pool buffers; packBuf/DefaultBuffer
		// backing never matches and is dropped to the GC as before.  The
		// buffer must not be used past this point (same contract as the
		// struct zeroing below).
		if len(msg.Data) > 0 {
			ReleaseWire(msg.Data)
		}
		*msg = dns.Msg{}
		m.pool.Put(msg)
	}
}

// NewBuffer creates a new Buffer pre-populated with the given number
// of buffers. Buffers are stored as *[]byte pointers to avoid interface-boxing
// allocations on every Put (see staticcheck SA6002).
//
// The Put-side slice-header escape (one 24-byte allocation per release) is a
// known, accepted cost: unlike the fixed-capacity pools above, Buffer's size
// is a runtime value, so the buffer cannot double as its own pooled element
// (an array-pointer pool needs a compile-time N), and a slot handed out with
// Get would never find its way back through the value-typed Put.
func NewBuffer(size, poolSize int) *Buffer {
	if size < 0 {
		size = 0
	}
	if poolSize < 0 {
		poolSize = 0
	}
	bufPool := &Buffer{
		size: size,
		pool: sync.Pool{
			New: func() any {
				b := make([]byte, size)
				return &b
			},
		},
	}
	for range poolSize {
		b := make([]byte, size)
		bufPool.pool.Put(&b)
	}
	return bufPool
}

// Get acquires a byte slice from the pool.
func (b *Buffer) Get() []byte {
	bufPtr := b.pool.Get()
	if bufPtr == nil {
		return make([]byte, b.size)
	}
	buf, ok := bufPtr.(*[]byte)
	if !ok {
		return make([]byte, b.size)
	}
	return *buf
}

// Put returns a byte slice to the pool. The slice must have exactly the
// expected capacity (b.size) — buffers that grew via append are discarded
// to maintain the pool's uniform-size invariant. The slice is normalized
// to full capacity and zeroed before returning.
func (b *Buffer) Put(buf []byte) {
	if buf != nil && cap(buf) == b.size {
		buf = buf[:b.size]
		clear(buf)
		b.pool.Put(&buf)
	}
}

// AcquirePackBuf returns a zero-length, UDPBufferSize-capacity packing
// buffer.  Set it as msg.Data before Pack: Pack reuses the capacity when
// the message fits, and callers release via ReleasePackBuf after the
// packed bytes have been consumed (the write/encrypt completes before the
// release).
func AcquirePackBuf() []byte {
	arr := packBufPool.Get().(*[UDPBufferSize]byte)
	return arr[:0]
}

// ReleasePackBuf returns a packing buffer to the pool when its capacity
// matches the class.  Pack-grown buffers (an oversized message) are
// dropped.  No clear: Pack writes every byte of the serialized message.
func ReleasePackBuf(b []byte) {
	if cap(b) == UDPBufferSize {
		packBufPool.Put((*[UDPBufferSize]byte)(b[:UDPBufferSize]))
	}
}
