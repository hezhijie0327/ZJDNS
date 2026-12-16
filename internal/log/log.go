// Package log provides a leveled logging logger with colored output and
// component-based filtering.
//
// Log Level Format:
//
//	error | warn | info | debug
//
// Component Filtering:
//
//	debug:UPSTREAM,RECURSION  → Debug level, only UPSTREAM + RECURSION components
//	info                       → Info level, all components
//
// Messages with a "PREFIX: " prefix are filtered by component; messages
// without a recognized prefix always pass through.
//
// ── Performance contract ──────────────────────────────────────────────────
// A FILTERED-OUT Debugf call costs ~20ns and three small short-lived
// allocations (the ...any boxing at the call site — measured cheaper than
// stdlib slog's disabled path).  The compiler heap-allocates the boxed args
// whenever they flow to fmt.Sprintf on ANY branch, so no in-package
// structure can remove it; calling log.Debugf anywhere is therefore SAFE by
// default — no gating ritual required.
//
// The exception is per-query hot loops (middleware chain, listeners): at
// 100k+ qps the boxing is measurable allocation churn.  There — and only
// there — wrap with `if log.IsDebug() { log.Debugf(...) }` (1.6ns, zero
// allocations when filtered; BenchmarkDebugfFiltered/Gated pin both costs).
package log

import (
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Level represents a logging severity level.
type Level int

// Logger manages leveled logging with configurable output and optional
// component-based filtering.
type Logger struct {
	level  atomic.Int32
	writer io.Writer
	// colorMap holds the per-level ANSI colors, or nothing when color is
	// off for the writer (see colorMapFor).
	colorMap []string
	// componentFilter is published lock-free: it is only written by
	// SetComponentFilter at startup, but every emitted log line reads it —
	// a per-line RWMutex made even filtered-out calls contend.
	componentFilter atomic.Pointer[map[string]bool] // nil = all enabled
}

// TimeCache caches the current time with periodic one-second updates.
type TimeCache struct {
	unixNano  atomic.Int64
	ticker    *time.Ticker
	done      chan struct{}
	closeOnce sync.Once
}

// Error level indicates a component failure or data loss risk.
// Warn level indicates a rare boundary condition or background task failure.
// Info level indicates a startup/shutdown lifecycle event or configuration
// summary.
// Debug level provides detailed hot-path information for debugging.
const (
	Error Level = iota
	Warn
	Info
	Debug
)

// DefaultLevel is the default logging level string.
const DefaultLevel = "info"

const (
	colorReset  = "\033[0m"
	colorRed    = "\033[31m"
	colorYellow = "\033[33m"
	colorGreen  = "\033[32m"
	colorCyan   = "\033[36m"
	colorBold   = "\033[1m"
)

const logTimeFormat = time.DateTime

var levelNames = [...]string{"ERROR", "WARN", "INFO", "DEBUG"}

// Default is the package-level default Logger instance.
var Default = NewLogger()

// DefaultTimeCache is the package-level default TimeCache.
var DefaultTimeCache = NewTimeCache()

// CanonicalPrefixes is the closed set of log component prefixes (AGENTS.md,
// "Logging") in the form they start a line: "CACHE: ...".  The component
// filter keys on it — a line belongs to a component only when its leading
// token is one of these; any other line passes a filter untouched, whether
// it carries no prefix or its first word merely ends in a colon.
var CanonicalPrefixes = map[string]struct{}{
	"TLS": {}, "CACHE": {}, "UPSTREAM": {}, "SERVER": {}, "EDNS": {},
	"RECURSION": {}, "SECURITY": {}, "TCPPOOL": {}, "LATENCY": {}, "CONFIG": {},
	"ZONE": {}, "PLAIN": {}, "PPROF": {}, "QUERY": {}, "RESULT": {},
	"SIGNAL": {}, "PANIC": {}, "DNSCRYPT": {}, "TLCP": {}, "RULESET": {},
	"DNS64": {}, "RESPONSE": {}, "ANY": {}, "IPDETECT": {}, "UDPPOOL": {},
	"DOH": {}, "RESOLVER": {}, "MQTYPE": {}, "SHARED": {}, "STATE": {},
}

// NewLogger creates a new Logger with default settings.
func NewLogger() *Logger {
	m := &Logger{writer: os.Stdout, colorMap: colorMapFor(os.Stdout)}
	m.level.Store(int32(Info))
	return m
}

// colorMapFor returns the per-level ANSI colors, or none when w is not a
// terminal or NO_COLOR is set (the no-color.org convention): a redirected
// stdout — service manager, log file — would otherwise collect escape bytes.
func colorMapFor(w io.Writer) []string {
	if os.Getenv("NO_COLOR") != "" || !isTerminal(w) {
		return nil
	}
	return []string{colorRed, colorYellow, colorGreen, colorCyan}
}

// isTerminal reports whether w is a character device — a console.  Pipes and
// files are not.
func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

// SetLevel sets the logging level, clamped to the valid range.
func (m *Logger) SetLevel(lvl Level) {
	if lvl < Error {
		lvl = Error
	} else if lvl > Debug {
		lvl = Debug
	}
	m.level.Store(int32(lvl))
}

// Level returns the current logging level.
func (m *Logger) Level() Level {
	return Level(m.level.Load())
}

// SetOutput redirects the logger's output and re-evaluates color for the new
// writer.  Startup-time only: the writer is published lock-free, like the
// component filter.
func (m *Logger) SetOutput(w io.Writer) {
	m.writer = w
	m.colorMap = colorMapFor(w)
}

// NewTimeCache creates and starts a new TimeCache.
func NewTimeCache() *TimeCache {
	t := &TimeCache{
		ticker: time.NewTicker(time.Second),
		done:   make(chan struct{}),
	}
	t.unixNano.Store(time.Now().UnixNano())

	go func() {
		defer func() {
			if r := recover(); r != nil {
				// Log panic to stderr since the log package itself panicked.
				fmt.Fprintf(os.Stderr, "PANIC: TimeCache: %v\n", r)
			}
		}()
		for {
			select {
			case <-t.ticker.C:
				t.unixNano.Store(time.Now().UnixNano())
			case <-t.done:
				return
			}
		}
	}()

	return t
}

// Now returns the current cached time.
func (t *TimeCache) Now() time.Time {
	return time.Unix(0, t.unixNano.Load())
}

// NowUnix returns the current cached Unix timestamp (seconds).
func NowUnix() int64 {
	return DefaultTimeCache.Now().Unix()
}

// NowUnixNano returns the current cached Unix timestamp (nanoseconds).
func NowUnixNano() int64 {
	return DefaultTimeCache.Now().UnixNano()
}

// Stop stops the time cache ticker and goroutine. It is safe to call multiple
// times.
func (t *TimeCache) Stop() {
	if t == nil {
		return
	}
	t.closeOnce.Do(func() {
		if t.done != nil {
			close(t.done)
		}
		if t.ticker != nil {
			t.ticker.Stop()
		}
	})
}

// SetComponentFilter sets the component filter. If components is empty, all
// components pass through (no filtering). Otherwise, only messages with a
// matching "PREFIX:" prefix are emitted. Messages without a recognized prefix
// always pass through.
func (m *Logger) SetComponentFilter(components []string) {
	if len(components) == 0 {
		m.componentFilter.Store(nil)
		return
	}
	filter := make(map[string]bool, len(components))
	for _, c := range components {
		c = strings.ToUpper(strings.TrimSpace(c))
		if c != "" {
			filter[c] = true
		}
	}
	if len(filter) == 0 {
		m.componentFilter.Store(nil)
		return
	}
	m.componentFilter.Store(&filter)
}

// Log logs a message at the specified level, respecting both the level
// threshold and any component filter.
func (m *Logger) Log(lvl Level, format string, args ...any) {
	if format == "" {
		return
	}
	if lvl < Error {
		lvl = Error
	} else if lvl > Debug {
		lvl = Debug
	}
	if lvl > Level(m.level.Load()) {
		return
	}

	// Check component filter: if set, only emit messages whose prefix
	// matches. Messages without a recognizable "PREFIX: " always pass.
	// Static "PREFIX: ..." formats (the canonical prefixes) are rejected
	// before formatting so filtered-out hot-path calls pay no Sprintf.
	// The rendered-message check below still applies for dynamic prefixes
	// passed as arguments (e.g. "%s: ..."), which would otherwise bypass
	// the filter.
	//
	// The filter only gates Info/Debug traffic — Error and Warn always pass
	// through, so a filtered component cannot swallow operational failures
	// (a config-load error under "info:CACHE" would otherwise exit the
	// process with no visible message).
	filter := m.componentFilter.Load()
	if filter != nil && lvl >= Info {
		if prefix := extractPrefix(format); prefix != "" && !(*filter)[prefix] {
			return
		}
	}
	message := sanitizeLogMessage(fmt.Sprintf(format, args...))
	if filter != nil && lvl >= Info {
		if prefix := extractPrefix(message); prefix != "" && !(*filter)[prefix] {
			return
		}
	}

	levelStr := levelNames[lvl]

	// Color is all-or-nothing: the timestamp in bold, the level in its
	// color, or plain text end to end.
	var levelColor, reset, bold string
	if int(lvl) < len(m.colorMap) {
		levelColor, reset, bold = m.colorMap[lvl], colorReset, colorBold
	}

	// NOTE: Format(logTimeFormat) allocates a string — intentional for non-hot-path logging.
	timestamp := DefaultTimeCache.Now().Format(logTimeFormat)

	logLine := fmt.Sprintf("%s[%s]%s %s%-5s%s %s\n",
		bold, timestamp, reset,
		levelColor, levelStr, reset,
		message)

	_, _ = fmt.Fprint(m.writer, logLine) // _, _ = bytes, error: stdout write failures are non-recoverable
}

// Error logs an error-level message.
func (m *Logger) Error(format string, args ...any) { m.Log(Error, format, args...) }

// Warn logs a warning-level message.
func (m *Logger) Warn(format string, args ...any) { m.Log(Warn, format, args...) }

// Info logs an info-level message.
func (m *Logger) Info(format string, args ...any) { m.Log(Info, format, args...) }

// Debug logs a debug-level message.
func (m *Logger) Debug(format string, args ...any) { m.Log(Debug, format, args...) }

// String returns the string representation of the Level.
func (l Level) String() string {
	switch l {
	case Error:
		return "error"
	case Warn:
		return "warn"
	case Info:
		return "info"
	case Debug:
		return "debug"
	default:
		return "unknown"
	}
}

// ParseLevelFilter parses a log level string that may include component
// filters in the format "level:comp1,comp2,...". Returns the level and a
// component list (nil components means no filtering). The defaultLevel is
// used when parsing fails.
func ParseLevelFilter(s string, defaultLevel Level) (lvl Level, components []string) {
	if s == "" {
		return defaultLevel, nil
	}

	// Split on colon: "debug:upstream,recursion" or plain "info".
	parts := strings.SplitN(s, ":", 2)
	levelStr := strings.TrimSpace(strings.ToLower(parts[0]))

	switch levelStr {
	case "error":
		lvl = Error
	case "warn":
		lvl = Warn
	case "info":
		lvl = Info
	case "debug":
		lvl = Debug
	default:
		return defaultLevel, nil
	}

	if len(parts) == 2 && parts[1] != "" {
		raw := strings.Split(parts[1], ",")
		components := make([]string, 0, len(raw))
		for _, c := range raw {
			c = strings.TrimSpace(c)
			if c != "" {
				components = append(components, c)
			}
		}
		if len(components) == 0 {
			return lvl, nil // empty component list — no filtering (nil = all pass)
		}
		return lvl, components
	}

	return lvl, nil
}

// extractPrefix returns the canonical component prefix a log message starts
// with ("UPSTREAM: querying..." → "UPSTREAM"), or "" when it carries none —
// no "TOKEN: " lead, or a token outside CanonicalPrefixes, which is then the
// first word of a sentence ("config file loaded: ...") rather than a
// component.
func extractPrefix(msg string) string {
	idx := strings.Index(msg, ":")
	if idx <= 0 || idx >= len(msg)-1 || msg[idx+1] != ' ' {
		return ""
	}
	if _, ok := CanonicalPrefixes[msg[:idx]]; !ok {
		return ""
	}
	return msg[:idx]
}

// Errorf logs an error-level message via the default logger.
func Errorf(format string, args ...any) { Default.Error(format, args...) }

// Warnf logs a warning-level message via the default logger.
func Warnf(format string, args ...any) { Default.Warn(format, args...) }

// Infof logs an info-level message via the default logger.
func Infof(format string, args ...any) { Default.Info(format, args...) }

// Debugf logs a debug-level message via the default logger.
//
// Worry-free by default: a filtered-out call costs ~20ns / 56 B (see the
// package performance contract).  Only per-query hot loops need the
// `if log.IsDebug()` gate.
func Debugf(format string, args ...any) { Default.Debug(format, args...) }

// IsDebug reports whether the default logger is at Debug level or higher.
func IsDebug() bool { return Default.Level() >= Debug }

// SetLevel sets the logging level on the default logger.
func SetLevel(lvl Level) { Default.SetLevel(lvl) }

func sanitizeLogMessage(msg string) string {
	if msg == "" {
		return msg
	}
	// Fast path: scan for any byte that needs replacement.
	// Replace NUL (0x00), control chars (0x01-0x1F), DEL (0x7F).
	needsReplace := false
	for i := 0; i < len(msg); i++ {
		c := msg[i]
		if c <= 0x1f || c == 0x7f {
			needsReplace = true
			break
		}
	}
	if !needsReplace {
		return msg
	}
	b := make([]byte, 0, len(msg))
	for i := 0; i < len(msg); i++ {
		c := msg[i]
		if c <= 0x1f || c == 0x7f {
			b = append(b, ' ')
		} else {
			b = append(b, c)
		}
	}
	return string(b)
}
