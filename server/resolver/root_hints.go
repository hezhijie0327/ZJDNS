package resolver

import (
	"errors"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"zjdns/config"
	"zjdns/internal/log"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"

	zdnsutil "zjdns/internal/dnsutil"
)

const (
	rootHintsFileName = "named.root"
	rootHintsURL      = "https://www.internic.net/domain/named.root"
)

var errNoRootHints = errors.New("no root servers found")

// rootHints maps root server FQDNs to their addresses (ip:port).
// Lazily populated from named.root on first access; empty until then.
// rootHintsMu serializes load attempts: a FAILED attempt leaves
// rootHintsLoaded false so the next walk retries, instead of a transient
// first-load failure (a slow first-run download, a not-yet-resolvable data
// dir) permanently bricking recursive resolution until restart.
// After the load succeeds the map never changes again, so every walk after
// the first reads it through the loaded flag without the mutex (the store
// to the flag happens-after the map write; Load()==true publishes it).
var (
	rootHints       map[string][]string
	rootHintsMu     sync.Mutex
	rootHintsLoaded atomic.Bool
	rootHintsWarned bool // one Warn per failure streak (AGENTS.md Warn sampling)
)

// LoadRootHints eagerly loads root server hints from named.root. Only needed
// for recursive resolution; upstream-only deployments can skip this call.
func LoadRootHints() {
	loadHints()
}

// loadHints returns the root server hints, loading from named.root on first
// access — retried on the next walk after a failure.  Returns an empty map
// while the load keeps failing.
func loadHints() map[string][]string {
	if rootHintsLoaded.Load() {
		return rootHints // lock-free: the map is frozen once loaded
	}
	rootHintsMu.Lock()
	defer rootHintsMu.Unlock()
	if !rootHintsLoaded.Load() {
		path := zdnsutil.ResolveDataFile(rootHintsFileName, rootHintsURL)
		if path == "" {
			rootHintsLoadFailed("root hints path determination failed")
			return rootHints
		}
		hints, err := loadRootHintsFromFile(path)
		if err != nil {
			rootHintsLoadFailed("loading root hints from " + path + " failed: " + err.Error())
			return rootHints
		}
		rootHints = hints
		rootHintsLoaded.Store(true)
		rootHintsWarned = false
		log.Infof("RECURSION: loaded %d root server(s) from %s", len(hints), path)
	}
	return rootHints
}

// rootHintsLoadFailed reports one failed load attempt, which leaves
// rootHintsLoaded false — the next walk retries.  Warn once per failure
// streak (AGENTS.md Warn sampling); the repeats inside one outage stay at
// Debug.
func rootHintsLoadFailed(cause string) {
	first := !rootHintsWarned
	rootHintsWarned = true
	if first {
		log.Warnf("RECURSION: %s — will retry on the next walk", cause)
		return
	}
	log.Debugf("RECURSION: %s — will retry on the next walk", cause)
}

// loadRootHintsFromFile parses a BIND-style named.root zone file and returns a
// map of root server FQDN → "ip:port" addresses.
func loadRootHintsFromFile(path string) (map[string][]string, error) {
	//nolint:gosec // path is derived from os.Executable(), not user input
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	nsNames := make(map[string]struct{})
	aRecords := make(map[string][]string)

	for line := range strings.SplitSeq(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, ";") {
			continue
		}
		rr, err := dns.New(line)
		if err != nil {
			continue
		}
		hdr := rr.Header()
		switch rr := rr.(type) {
		case *dns.NS:
			if hdr.Name == "." {
				nsNames[dnsutil.Fqdn(rr.Ns)] = struct{}{}
			}
		case *dns.A:
			aRecords[strings.ToLower(hdr.Name)] = append(aRecords[strings.ToLower(hdr.Name)],
				net.JoinHostPort(rr.A.String(), config.DefaultUDPPort))
		case *dns.AAAA:
			aRecords[strings.ToLower(hdr.Name)] = append(aRecords[strings.ToLower(hdr.Name)],
				net.JoinHostPort(rr.AAAA.String(), config.DefaultUDPPort))
		}
	}

	hints := make(map[string][]string, len(nsNames))
	for name := range nsNames {
		key := strings.ToLower(name)
		if addrs := aRecords[key]; len(addrs) > 0 {
			hints[name] = addrs
		}
	}

	if len(hints) == 0 {
		return nil, errNoRootHints
	}
	return hints, nil
}
