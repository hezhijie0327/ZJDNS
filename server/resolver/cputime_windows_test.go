//go:build windows

package resolver

import (
	"time"

	"golang.org/x/sys/windows"
)

// cpuTimeMS reports this process's CPU time (kernel + user) in milliseconds —
// the Windows counterpart of the unix Getrusage build; the fuller sum is
// free here and only widens what the no-spin assertion can catch.
func cpuTimeMS() float64 {
	var creation, exit, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(windows.CurrentProcess(), &creation, &exit, &kernel, &user); err != nil {
		return 0
	}
	total := time.Duration(kernel.Nanoseconds()) + time.Duration(user.Nanoseconds())
	return float64(total) / float64(time.Millisecond)
}
