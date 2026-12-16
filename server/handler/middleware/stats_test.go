package middleware

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
	"zjdns/cache"
	"zjdns/config"
	"zjdns/edns"
	"zjdns/internal/stats"
	"zjdns/server/handler"
	"zjdns/server/resolver"
	"zjdns/server/resolver/dnssec"

	"codeberg.org/miekg/dns"
)

// statsCaptureStore records what the Stats middleware journals.
type statsCaptureStore struct {
	cache.Store
	mu      sync.Mutex
	records []*stats.RequestRecord
}

func (s *statsCaptureStore) RecordRequest(r *stats.RequestRecord) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// Copy: the middleware releases the record to its pool right after this
	// call, and the release zeroes the struct.
	cp := *r
	s.records = append(s.records, &cp)
}

func (s *statsCaptureStore) captured() []*stats.RequestRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.records
}

// TestStatsRecordLatencyResolution pins the recording-path clock: a query
// whose chain takes 2ms must journal a measurable elapsed time.  The
// former log.NowUnixNano() clock refreshed once per second — a
// millisecond-scale query read 0 ms, making avg latency garbage.
func TestStatsRecordLatencyResolution(t *testing.T) {
	store := &statsCaptureStore{}
	m := (&Stats{store: store}).Wrap(handler.QueryHandlerFunc(func(_ context.Context, qctx *handler.QueryContext) error {
		time.Sleep(2 * time.Millisecond)
		qctx.Result = stats.ResultMiss
		qctx.Res = handler.BuildResponseMsg(qctx.Req)
		return nil
	}))

	req := new(dns.Msg)
	req.Question = []dns.RR{&dns.A{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET}}}
	chain := handler.NewHandler(m, context.Background())
	if resp := chain.ServeDNS(req, &edns.RequestMeta{}); resp == nil {
		t.Fatal("ServeDNS returned no response")
	}

	records := store.captured()
	if len(records) != 1 {
		t.Fatalf("journalled %d records, want 1", len(records))
	}
	rec := records[0]
	if rec.Elapsed < 2*time.Millisecond {
		t.Fatalf("journalled elapsed = %v, want >= 2ms — the clock cannot resolve millisecond-scale queries", rec.Elapsed)
	}
}

// TestStatsDNSSECClass pins the DNSSEC class of the journal: only a
// validation verdict reads as bogus.  Resolution failures carry their EDE in
// the same field — a lame delegation's No Reachable Authority, an upstream's
// own code — and those are reachability problems, not DNSSEC.
func TestStatsDNSSECClass(t *testing.T) {
	for _, tc := range []struct {
		label  string
		result string
		qr     *resolver.QueryResult
		want   string
	}{
		{"validated", stats.ResultMiss, &resolver.QueryResult{Validated: true}, config.DNSSECStatusSecure},
		{"unvalidated", stats.ResultMiss, &resolver.QueryResult{}, config.DNSSECStatusInsecure},
		{"rrsigs missing", stats.ResultMiss, &resolver.QueryResult{DNSSECEDE: dns.ExtendedErrorRRSIGsMissing}, config.DNSSECStatusBogus},
		{"validation limit", stats.ResultMiss, &resolver.QueryResult{DNSSECEDE: dnssec.EDEZJDNSValidationLimit}, config.DNSSECStatusInsecure},
		{"lame delegation", stats.ResultError, &resolver.QueryResult{Err: errors.New("lame delegation"), DNSSECEDE: dns.ExtendedErrorNoReachableAuthority}, ""},
		{"upstream network error", stats.ResultError, &resolver.QueryResult{Err: &resolver.DNSSECError{EDECode: dns.ExtendedErrorNetworkError}}, ""},
		{"upstream bogus report", stats.ResultError, &resolver.QueryResult{Err: &resolver.DNSSECError{EDECode: dns.ExtendedErrorDNSBogus}}, config.DNSSECStatusBogus},
		{"transport failure", stats.ResultError, &resolver.QueryResult{Err: errors.New("deadline exceeded")}, ""},
	} {
		t.Run(tc.label, func(t *testing.T) {
			store := &statsCaptureStore{}
			m := (&Stats{store: store}).Wrap(handler.QueryHandlerFunc(func(_ context.Context, qctx *handler.QueryContext) error {
				qctx.Result = tc.result
				qctx.ResolutionResult = tc.qr
				if tc.qr.Err != nil {
					return tc.qr.Err
				}
				qctx.Res = handler.BuildResponseMsg(qctx.Req)
				return nil
			}))

			req := new(dns.Msg)
			req.Question = []dns.RR{&dns.A{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET}}}
			handler.NewHandler(m, context.Background()).ServeDNS(req, &edns.RequestMeta{})

			records := store.captured()
			if len(records) != 1 {
				t.Fatalf("journalled %d records, want 1", len(records))
			}
			if records[0].DNSSECStatus != tc.want {
				t.Fatalf("DNSSECStatus = %q, want %q", records[0].DNSSECStatus, tc.want)
			}
		})
	}
}

// TestStatsRejectedClass pins the ST-4 classification: a FORMERR rejection
// from Validation (a class that used to set no Result and went unjournaled)
// is journaled as stats.ResultRejected.
func TestStatsRejectedClass(t *testing.T) {
	store := &statsCaptureStore{}
	m := (&Stats{store: store}).Wrap((&Validation{}).Wrap(handler.QueryHandlerFunc(func(_ context.Context, _ *handler.QueryContext) error {
		t.Error("next must not run for a rejected query")
		return nil
	})))

	req := new(dns.Msg)
	req.Question = []dns.RR{
		&dns.A{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET}},
		&dns.A{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET}},
	}
	chain := handler.NewHandler(m, context.Background())
	chain.ServeDNS(req, &edns.RequestMeta{})

	records := store.captured()
	if len(records) != 1 {
		t.Fatalf("journalled %d records, want 1 (rejected queries must be journaled)", len(records))
	}
	if records[0].Result != stats.ResultRejected {
		t.Fatalf("Result = %q, want %q", records[0].Result, stats.ResultRejected)
	}
	if records[0].Rcode != int(dns.RcodeFormatError) {
		t.Fatalf("Rcode = %d, want FORMERR", records[0].Rcode)
	}
}
