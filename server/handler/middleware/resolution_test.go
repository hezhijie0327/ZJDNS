package middleware

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
	"zjdns/config"
	"zjdns/edns"
	"zjdns/internal/stats"
	"zjdns/server/handler"
	"zjdns/server/resolver"

	"codeberg.org/miekg/dns"
)

// cdFakeResolver mirrors the production dnssec_enforce contract at the
// resolver boundary: a CD=0 query gets the bogus response masked into a
// DNSSEC failure, a CD=1 query receives the full unmasked response (the
// server/resolver forward masking gates key on question.CD).  The first
// query blocks until release so a second query joins the pending group
// while the first is in flight.
type cdFakeResolver struct {
	entered atomic.Int32 // atomic: resolver.Query invocations
	started chan struct{}
	release chan struct{}
}

func (r *cdFakeResolver) Query(_ context.Context, question handler.Question, _ *edns.ECSOption) *resolver.QueryResult {
	if n := r.entered.Add(1); n == 1 {
		close(r.started)
		<-r.release
	}
	if question.CD {
		return &resolver.QueryResult{
			Answer:    []dns.RR{testARecord("192.0.2.1")},
			DNSSECEDE: dns.ExtendedErrorDNSBogus,
		}
	}
	return &resolver.QueryResult{Err: &resolver.DNSSECError{EDECode: dns.ExtendedErrorDNSBogus, Message: "bogus"}}
}

func (r *cdFakeResolver) UpstreamServers() []*config.UpstreamServer { return nil }

func (r *cdFakeResolver) IsTrustedRootKeyTag(uint16) bool { return false }

// resolutionQctx builds the query context Resolution reads: canonical
// question fields plus the client's DO (ClientRequestedDNSSEC) and CD
// (Req.CheckingDisabled) bits.
func resolutionQctx(t *testing.T, cd, dnssecOK bool) *handler.QueryContext {
	t.Helper()
	req := testQuery(t)
	req.CheckingDisabled = cd
	qctx := &handler.QueryContext{Req: req, ClientRequestedDNSSEC: dnssecOK}
	return initQuestion(qctx)
}

// resolutionHandler builds ONE Resolution middleware whose pending group is
// shared by every query that runs through the returned handler — the dedup
// under test only sees queries served by the same instance.
func resolutionHandler(res handler.Resolver) handler.QueryHandler {
	m := &Resolution{resolver: res, pending: handler.NewPendingRequests()}
	return m.Wrap(handler.QueryHandlerFunc(func(_ context.Context, _ *handler.QueryContext) error {
		return nil
	}))
}

// serveResolution runs one query through the shared Resolution handler and
// returns its resolution result.
func serveResolution(t *testing.T, h handler.QueryHandler, qctx *handler.QueryContext) *resolver.QueryResult {
	t.Helper()
	if err := h.ServeDNS(context.Background(), qctx); err != nil {
		t.Fatalf("ServeDNS: %v", err)
	}
	return qctx.ResolutionResult
}

// runCDFollowerCase drives one leader/follower pair through ONE Resolution
// middleware (a shared pending group): the leader blocks in the resolver,
// the follower joins while the leader is in flight, then both finish.  The
// follower must always resolve on its own key — the resolver is entered
// exactly twice.
func runCDFollowerCase(t *testing.T, leaderCD, leaderDO, followerCD, followerDO bool) (leader, follower *resolver.QueryResult) {
	t.Helper()
	res := &cdFakeResolver{started: make(chan struct{}), release: make(chan struct{})}
	h := resolutionHandler(res)
	leaderDone := make(chan *resolver.QueryResult, 1)
	go func() {
		leaderDone <- serveResolution(t, h, resolutionQctx(t, leaderCD, leaderDO))
	}()
	<-res.started
	followerDone := make(chan *resolver.QueryResult, 1)
	go func() {
		followerDone <- serveResolution(t, h, resolutionQctx(t, followerCD, followerDO))
	}()
	// Give the follower the chance to join (or wrongly share) while the
	// leader is still in flight, then let the leader finish.
	deadline := time.After(2 * time.Second)
	for res.entered.Load() < 2 {
		select {
		case <-deadline:
			t.Fatal("follower never reached the resolver — it shared the leader's dedup result")
		default:
			time.Sleep(time.Millisecond)
		}
	}
	close(res.release)
	return <-leaderDone, <-followerDone
}

// TestResolution_CDFollowerNeverSharesCDLeaderResult: two concurrent queries
// for the same name differing only in CD must never share one dedup result —
// with dnssec_enforce on, the resolver masks bogus into SERVFAIL for CD=0
// and serves the full response for CD=1 (RFC 4035 §5.5).
func TestResolution_CDFollowerNeverSharesCDLeaderResult(t *testing.T) {
	// Leader CD=1 in flight; a DO=1 CD=0 follower joins.  The follower must
	// resolve on its own and receive the masked (failure) verdict, never the
	// leader's unmasked response.
	leader, follower := runCDFollowerCase(t, true, false, false, true)

	if leader.Err != nil || len(leader.Answer) != 1 {
		t.Fatalf("CD=1 leader = %+v, want the full unmasked response", leader)
	}
	if follower.Err == nil {
		t.Fatalf("CD=0 DO=1 follower shared the CD=1 leader's result: %+v — the unmasked bogus response bypasses the dnssec_enforce SERVFAIL", follower)
	}
}

// TestResolution_CDLeaderNeverSharesCDZeroLeaderResult: the reverse
// direction — a CD=1 follower of an in-flight CD=0 leader must receive the
// full response, not the leader's enforce-masking failure.
func TestResolution_CDLeaderNeverSharesCDZeroLeaderResult(t *testing.T) {
	// DO=1 CD=0 leader: under the folded key this collides with CD=1.
	leader, follower := runCDFollowerCase(t, false, true, true, false)

	if leader.Err == nil {
		t.Fatalf("CD=0 leader = %+v, want the dnssec_enforce failure", leader)
	}
	if follower.Err != nil || len(follower.Answer) != 1 {
		t.Fatalf("CD=1 follower shared the CD=0 leader's failure: %+v — RFC 4035 §5.5 wants the full response", follower)
	}
}

// TestResolution_RefusesUnansweredNonINClass pins the terminal's class gate:
// CHAOS is served by zone rules alone (the introspection endpoints and
// operator data).  A CH query no rule answered has nothing upstream that
// could answer it for this server — forwarding it leaked the query and came
// back an upstream-dependent SERVFAIL.
func TestResolution_RefusesUnansweredNonINClass(t *testing.T) {
	res := &cdFakeResolver{started: make(chan struct{}), release: make(chan struct{})}
	close(res.release)
	h := resolutionHandler(res)

	req := new(dns.Msg)
	req.Question = []dns.RR{&dns.TXT{Hdr: dns.Header{Name: "no-such-endpoint.zjdns.", Class: dns.ClassCHAOS}}}
	qctx := initQuestion(&handler.QueryContext{Req: req})
	if err := h.ServeDNS(context.Background(), qctx); err != nil {
		t.Fatalf("ServeDNS: %v", err)
	}
	if n := res.entered.Load(); n != 0 {
		t.Fatalf("resolver entered %d time(s), want 0 — a CH query must not be forwarded", n)
	}
	if qctx.Res == nil || qctx.Res.Rcode != dns.RcodeRefused {
		t.Fatalf("response = %v, want REFUSED", qctx.Res)
	}
	if qctx.EDE == nil || qctx.EDE.InfoCode != dns.ExtendedErrorProhibited {
		t.Fatalf("EDE = %v, want Prohibited (RFC 8914 §4.19)", qctx.EDE)
	}
	if qctx.Result != stats.ResultRejected {
		t.Fatalf("Result = %q, want %q", qctx.Result, stats.ResultRejected)
	}
}
