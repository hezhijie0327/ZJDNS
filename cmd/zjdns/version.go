package main

import (
	"runtime"
	"strings"
)

// ProjectName is the name of the project.
// Version is the current semantic version of the server.
// CommitHash is the git commit hash from which the binary was built.
// BuildTime is the UTC timestamp of when the binary was built.
var (
	ProjectName = "ZJDNS"
	Version     = "8.4.0"
	CommitHash  = "" // set via ldflags: -X main.CommitHash=$(git rev-parse --short HEAD)
	BuildTime   = "" // set via ldflags: -X main.BuildTime=$(date -u +%Y-%m-%dT%H:%M:%SZ)
)

// productVersion is the server's own version string — the semantic version
// plus whatever provenance the build stamped.  It is what version.server and
// version.bind answer — the BIND ad-hoc TXT convention RFC 4892 §1 mentions
// only in passing (it defines id.server/hostname.bind) — so it carries no
// toolchain detail.
func productVersion() string {
	// Each ldflags-populated field is surfaced independently — a build
	// pipeline that sets only one of CommitHash/BuildTime still shows the
	// provenance it has instead of silently dropping both.
	var parts []string
	if CommitHash != "" {
		parts = append(parts, CommitHash)
	}
	if BuildTime != "" {
		parts = append(parts, BuildTime)
	}
	if len(parts) == 0 {
		return "v" + Version
	}
	return "v" + Version + "-" + strings.Join(parts, "@")
}

// getVersion is productVersion plus the Go runtime the binary was built
// with — what the startup banner shows.
func getVersion() string {
	return productVersion() + " (" + runtime.Version() + ")"
}
