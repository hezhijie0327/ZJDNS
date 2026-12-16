//go:build !windows

package dnsutil

// dangerousRoots lists the directories no operator-supplied file (zone
// files, certificates, keys) may live in or under: system state and device
// trees, where a mistyped path would read — or a later write clobber — OS
// state.  Matched as whole directories (isUnderDir), so the bare "/etc"
// is rejected like "/etc/passwd".  The Windows counterpart lives in
// dangerous_windows.go: this list is vacuous against C:\... paths.
var dangerousRoots = []string{"/etc", "/proc", "/sys", "/dev", "/run"}
