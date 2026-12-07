//go:build unix

package resolver

import "syscall"

// cpuTimeMS reports this process's user CPU time in milliseconds.
func cpuTimeMS() float64 {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		return 0
	}
	return (float64(ru.Utime.Sec) + float64(ru.Utime.Usec)/1e6) * 1000
}
