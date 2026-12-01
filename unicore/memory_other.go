//go:build !linux && !darwin && !windows

package unicore

func totalMemory() int64 { return 0 }
