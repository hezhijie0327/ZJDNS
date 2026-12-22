// Relay URI-template handling (RFC 9230 §4.1): the two canonical forms
// ({?targethost,targetpath} query form, {targethost}/{targetpath} path
// form), their structural validation, and the Cache-Control max-age parser
// the configs freshness uses.

package odoh

import (
	"errors"
	"fmt"
	"math"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
	"zjdns/config"
)

// expandODoHRelay expands an RFC 9230 §4.1 relay URI template with the
// target's host and path.  Both canonical forms are supported: the query
// form "{?targethost,targetpath}" and the path form
// "{targethost}/{targetpath}".
func expandODoHRelay(tmpl string, targetURL *url.URL) (*url.URL, error) {
	// RFC 9230 §4.1: "Clients MUST ignore configurations that do not
	// conform to this template" — the structural pass runs before any
	// expansion so a non-conforming template fails at endpoint build time.
	if err := validateODoHRelayTemplate(tmpl); err != nil {
		return nil, err
	}

	// RFC 9230 §4.1 targethost is the target hostname; the port rides along
	// only when it is not the default (routedns's client sends hostname-only
	// targethost — 443 targets stay compatible everywhere, non-443 targets
	// need a relay that accepts host:port, as ZJDNS's own relay does).
	targetHost := targetURL.Hostname()
	if port := targetURL.Port(); port != "" && port != config.DefaultODoHPort {
		targetHost = net.JoinHostPort(targetHost, port)
	}
	targetPath := targetURL.Path
	if targetPath == "" {
		targetPath = config.DefaultODoHTargetPath
	}

	var b strings.Builder
	rest := tmpl
	for {
		open := strings.Index(rest, "{")
		if open < 0 {
			b.WriteString(rest)
			break
		}
		end := strings.Index(rest[open:], "}")
		if end < 0 {
			return nil, errors.New("unclosed template group")
		}
		b.WriteString(rest[:open])
		group := rest[open+1 : open+end]
		rest = rest[open+end+1:]
		queryForm := strings.HasPrefix(group, "?")
		if queryForm {
			group = group[1:]
		}
		var parts []string
		for v := range strings.SplitSeq(group, ",") {
			// RFC 6570 §1.5: values are pct-encoded outside the unreserved
			// set — QueryEscape in the form-style query expansion (§3.2.7),
			// PathEscape in the simple string expansion (§3.2.1, the ":"
			// of a host:port stays a legal path-segment character, RFC 3986
			// §3.3).  targetpath keeps its leading slash, which §3.2.1
			// encodes as %2F.  The de-facto interop form is the query form:
			// routedns, dnscrypt-proxy and ZJDNS's own relay all parse it
			// exclusively.
			var value string
			switch v {
			case "targethost":
				value = targetHost
			case "targetpath":
				value = targetPath
			default:
				return nil, fmt.Errorf("unsupported variable %q (want targethost, targetpath)", v)
			}
			if queryForm {
				parts = append(parts, v+"="+url.QueryEscape(value))
			} else {
				parts = append(parts, url.PathEscape(value))
			}
		}
		if queryForm {
			b.WriteString("?")
			b.WriteString(strings.Join(parts, "&"))
		} else {
			// Path form: the validator guarantees each group carries exactly
			// one of the two variables.
			if len(parts) != 1 {
				return nil, errors.New("path-form group must hold a single variable")
			}
			b.WriteString(parts[0])
		}
	}
	expanded, err := url.Parse(b.String())
	if err != nil {
		return nil, fmt.Errorf("expanded relay %q: %w", b.String(), err)
	}
	if expanded.Scheme != "https" || expanded.Hostname() == "" {
		return nil, fmt.Errorf("expanded relay %q must be an https URL with a host", b.String())
	}
	if expanded.Port() == "" {
		expanded.Host = net.JoinHostPort(expanded.Hostname(), config.DefaultODoHPort)
	}
	return expanded, nil
}

// validateODoHRelayTemplate structurally checks a relay URI template against
// RFC 9230 §4.1: the template MUST contain both "targethost" and
// "targetpath" exactly once, MUST NOT contain any other variables, and the
// variables MUST be within the path or query components — a group in the
// authority or the fragment is non-conforming, as is a second query-form
// group (the expander joins only one "?").  Path-form groups hold a single
// variable, matching the expansion the caller performs.
func validateODoHRelayTemplate(tmpl string) error {
	// The fragment starts at the first "#"; the authority spans "scheme://"
	// up to the first "/" after it (the whole remainder when the template
	// has no path).
	fragmentStart := strings.IndexByte(tmpl, '#')
	authorityEnd := -1
	if schemeEnd := strings.Index(tmpl, "://"); schemeEnd >= 0 {
		authorityEnd = len(tmpl)
		if i := strings.IndexByte(tmpl[schemeEnd+3:], '/'); i >= 0 {
			authorityEnd = schemeEnd + 3 + i
		}
	}

	seen := make(map[string]bool, 2)
	queryGroups := 0
	for pos := 0; pos < len(tmpl); {
		open := strings.IndexByte(tmpl[pos:], '{')
		if open < 0 {
			break
		}
		pos += open
		end := strings.IndexByte(tmpl[pos:], '}')
		if end < 0 {
			return errors.New("unclosed template group")
		}
		end += pos
		switch {
		case fragmentStart >= 0 && pos >= fragmentStart:
			return errors.New("template group in the fragment component")
		case pos < authorityEnd:
			return errors.New("template group in the authority component")
		}
		group := tmpl[pos+1 : end]
		pos = end + 1

		queryForm := strings.HasPrefix(group, "?")
		if queryForm {
			group = group[1:]
			queryGroups++
			if queryGroups > 1 {
				return errors.New("multiple query-form groups")
			}
		} else if strings.Contains(group, ",") {
			return errors.New("path-form group must hold a single variable")
		}
		for v := range strings.SplitSeq(group, ",") {
			if v != "targethost" && v != "targetpath" {
				return fmt.Errorf("unsupported variable %q (want targethost, targetpath)", v)
			}
			if seen[v] {
				return fmt.Errorf("duplicate variable %q", v)
			}
			seen[v] = true
		}
	}
	if !seen["targethost"] || !seen["targetpath"] {
		return errors.New("template must contain targethost and targetpath exactly once each")
	}
	return nil
}

// parseMaxAge extracts the max-age directive from a Cache-Control header
// (RFC 9111 §4.2.1 — seconds, case-insensitive directive).  Returns 0 when
// the header is absent or malformed; the caller falls back to
// DefaultODoHConfigTTL for that.
func parseMaxAge(cacheControl string) time.Duration {
	for v := range strings.SplitSeq(cacheControl, ",") {
		directive := strings.TrimSpace(v)
		value, ok := strings.CutPrefix(directive, "max-age=")
		if !ok {
			continue
		}
		seconds, err := strconv.Atoi(strings.TrimSpace(value))
		// Bound before the multiply: the product must fit a Duration, or it
		// wraps into whatever the clamping downstream happens to catch.
		if err != nil || seconds < 0 || seconds > math.MaxInt64/int(time.Second) {
			return 0
		}
		return time.Duration(seconds) * time.Second
	}
	return 0
}
