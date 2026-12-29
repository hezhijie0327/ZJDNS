package odoh

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"zjdns/config"
	"zjdns/internal/stats"
)

// relayStatsCapture records what the relay role hands the journal (copies —
// the record returns to the pool after RecordRequest).
type relayStatsCapture struct{ recs []stats.RequestRecord }

func (c *relayStatsCapture) RecordRequest(r *stats.RequestRecord) {
	c.recs = append(c.recs, *r)
}

// TestServeODoHRelayStats pins the relay role's journal records: a forwarded
// exchange is ResultRelayed under the family's *-relay label with no qname
// and Rcode -1 (the journal's "other" rcode bucket); a policy denial is
// ResultBlocked and an envelope error ResultRejected, on the same label.
// Target-role queries never carry the relay label (they resolve through the
// pipeline under odoh / odoh3 / odoh-tlcp).
func TestServeODoHRelayStats(t *testing.T) {
	targetCore, kp := newODoHTestServer(t)
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetCore.dispatch(w, r, targetCore.dohFamily)
	}))
	t.Cleanup(target.Close)
	targetHost := relayHopHost(target)

	relay := newODoHRelayTestServer(t, odohTestRoots(target), true, false)
	odohTestAllowTargetPort(t, relay, true, targetHost)
	rec := &relayStatsCapture{}
	relay.SetRelayRecorder(rec)

	// Forwarded exchange.
	r, _ := odohSealedRequest(t, nil, kp, relayPath(targetHost))
	w := httptest.NewRecorder()
	relay.dispatch(w, r, relay.dohFamily)
	if w.Code != http.StatusOK {
		t.Fatalf("forward status = %d body=%s", w.Code, w.Body.String())
	}
	// Envelope error: GET on the relay path.
	w = httptest.NewRecorder()
	relay.dispatch(w, httptest.NewRequest(http.MethodGet, relayPath(targetHost), http.NoBody), relay.dohFamily)
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET status = %d, want 405", w.Code)
	}
	// Policy denial: a port outside the allow list (only the target's
	// ephemeral port and 443 are allowed).
	r, _ = odohSealedRequest(t, nil, kp, relayPath("127.0.0.1:1"))
	w = httptest.NewRecorder()
	relay.dispatch(w, r, relay.dohFamily)
	if w.Code != http.StatusForbidden {
		t.Fatalf("port denial status = %d, want 403", w.Code)
	}

	want := []struct{ result, proto string }{
		{stats.ResultRelayed, config.ProtoODoHRelay},
		{stats.ResultRejected, config.ProtoODoHRelay},
		{stats.ResultBlocked, config.ProtoODoHRelay},
	}
	if len(rec.recs) != len(want) {
		t.Fatalf("records = %d, want %d (%+v)", len(rec.recs), len(want), rec.recs)
	}
	for i, w := range want {
		got := rec.recs[i]
		if got.Result != w.result || got.Protocol != w.proto || got.Qname != "" || got.Rcode != -1 {
			t.Errorf("record %d = %+v, want result=%s proto=%s qname=\"\" rcode=-1", i, got, w.result, w.proto)
		}
	}
}
