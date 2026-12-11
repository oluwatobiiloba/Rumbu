//go:build linux || darwin

package obs

import (
	"runtime"
	"syscall"
)

// MaxRSSBytes returns the peak resident set size in bytes, or 0 on error.
func MaxRSSBytes() int64 {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		return 0
	}
	n := int64(ru.Maxrss)
	if runtime.GOOS == "linux" {
		return n * 1024 // Linux reports KiB; darwin reports bytes.
	}
	return n
}
