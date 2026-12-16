//go:build windows

package dnsutil

import "os"

// dangerousRoots is the Windows counterpart of dangerous_unix.go: the OS
// and machine-wide application trees.  Roots come from the environment so a
// non-system drive letter (D:\Windows) is covered too; an unset variable
// contributes nothing.
var dangerousRoots = windowsDangerousRoots()

func windowsDangerousRoots() []string {
	var roots []string
	for _, name := range []string{"SystemRoot", "ProgramFiles", "ProgramFiles(x86)", "ProgramData"} {
		if v := os.Getenv(name); v != "" {
			roots = append(roots, v)
		}
	}
	return roots
}
