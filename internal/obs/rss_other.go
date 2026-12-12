//go:build !(linux || darwin)

package obs

// MaxRSSBytes is unsupported on this platform and returns 0.
func MaxRSSBytes() int64 { return 0 }
