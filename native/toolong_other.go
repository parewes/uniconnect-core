//go:build !windows

package native

func tooLong(error) bool { return false } // the rest of the packet is cut off in silence
