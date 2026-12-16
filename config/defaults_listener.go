package config

import "time"

// =============================================================================
// Listener Hardening — inbound admission and HTTP-layer bounds for listeners.
// =============================================================================

const (
	// DefaultQUICMaxIncomingUniStreams is the DoQ server's incoming
	// unidirectional stream limit.  RFC 9250 §4.1: a DoQ client opens only
	// bidirectional streams (one query each) — incoming uni streams exist
	// solely to exhaust server memory (dnsproxy AGDNS-4233 shape).  The
	// negative sentinel is deliberate: quic-go populates a ZERO value with
	// its 100-stream default, while a NEGATIVE value becomes 0 — and with
	// zero credit any uni-stream open is rejected outright (the transport
	// parameters advertise MAX_STREAMS_UNI=0, and an attempt closes the
	// connection with STREAM_LIMIT_ERROR) instead of blocking.
	DefaultQUICMaxIncomingUniStreams = -1

	// DefaultHTTP3MaxIncomingUniStreams bounds DoH3 incoming uni streams.
	// HTTP/3 needs a handful: control + QPACK encoder/decoder are opened by
	// the client (RFC 9114 §6.2); 16 admits those comfortably while
	// refusing the memory-exhaustion flood.
	DefaultHTTP3MaxIncomingUniStreams = 16

	// DefaultQUICStreamReceiveWindow bounds per-stream flow control on the
	// QUIC-based listeners (DoQ/DoH3).  A DNS message is at most 64 KiB +
	// overhead, so the quic-go default cap (6 MB per stream) is pure
	// attack surface: initial 128 KiB admits any legal frame, and the max
	// held at the same value disables auto-tuning growth.
	DefaultQUICStreamReceiveWindow = 128 << 10

	// DefaultQUICConnectionReceiveWindow bounds connection-level flow
	// control across all streams of one QUIC connection (see
	// DefaultQUICStreamReceiveWindow).
	DefaultQUICConnectionReceiveWindow = 1 << 20

	// DefaultHTTPMaxHeaderBytes caps the header + request line an inbound
	// HTTP request may occupy (net/http default: 1 MiB).  The load-bearing
	// floor is the RFC 8484 §4.1 GET form: base64url of a 64 KiB dns
	// parameter alone reaches ~88 KB, so the value must exceed that; 128
	// KiB admits every legal GET while stopping megabyte-URI parse floods
	// before net/url ever sees them.
	DefaultHTTPMaxHeaderBytes = 128 << 10

	// DefaultHTTPReadTimeout bounds the whole request-body read on the
	// DoH-family servers.  ReadHeaderTimeout (DefaultHTTPReadHeaderTimeout)
	// stops a slowloris header, but IdleTimeout does not apply mid-request
	// — without ReadTimeout a client dripping the POST body 1 byte/s holds
	// its connection slot (and LimitListener cap) for hours.
	DefaultHTTPReadTimeout = 30 * time.Second
)
