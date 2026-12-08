package pool

import "errors"

// Sentinel errors returned by the pooled connection/exchange hot paths.
// Callers classify failures with errors.Is instead of formatting — per-query
// errors must not allocate (every closed-conn, collision and saturated-pool
// failure builds no formatted string).  Dial-time errors keep
// fmt.Errorf("%w") wraps: the dynamic address context is worth keeping
// there, and dials are cold.
var (
	ErrConnClosed        = errors.New("connection closed")
	ErrKeyCollision      = errors.New("match key collision")
	ErrNoAvailableSocket = errors.New("no available socket")
	ErrPoolShutdown      = errors.New("pool shut down")
	ErrMaxConnsReached   = errors.New("max conns reached for key")
	ErrWriteFailed       = errors.New("write failed")
)
