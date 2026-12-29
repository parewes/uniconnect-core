//go:build !linux && !windows

package native

func totalMemory() int64 { return 0 }
