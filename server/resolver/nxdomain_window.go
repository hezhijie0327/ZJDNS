// The NXDOMAIN deferral window: the single arm-once timer both wait loops
// share.  First NXDOMAIN vote arms the window (DefaultNXDOMAINDeferralWindow);
// a zero window serves the collected NXDOMAIN immediately; the timer fires
// once and the loop drains a concurrent NOERROR winner before serving.

package resolver

import (
	"time"
	"zjdns/config"
)

// nxdomainWindow is the deferral-timer state machine shared by the forward
// fan-out and the recursive authority walk.
type nxdomainWindow struct {
	timer *time.Timer
	ch    <-chan time.Time
}

// expiry reports the fired channel (select arm).
func (w *nxdomainWindow) expiry() <-chan time.Time {
	return w.ch
}

// arm starts the deferral window once — later votes reuse the same timer
// (the first NXDOMAIN vote opened the window; the window does not extend).
func (w *nxdomainWindow) arm() {
	if w.timer == nil {
		w.timer = time.NewTimer(config.DefaultNXDOMAINDeferralWindow)
		w.ch = w.timer.C
	}
}

// immediate reports the zero-window configuration: the collected NXDOMAIN
// serves on vote, no timer churn at all.
func immediateNXDOMAIN() bool {
	return config.DefaultNXDOMAINDeferralWindow <= 0
}

// stop releases the timer (defer in the owning wait loop).
func (w *nxdomainWindow) stop() {
	if w.timer != nil {
		w.timer.Stop()
	}
}
