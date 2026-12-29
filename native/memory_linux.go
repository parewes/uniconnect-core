package native

import "golang.org/x/sys/unix"

// totalMemory is all of the memory of the machine in bytes; 0: unknown.
func totalMemory() int64 {
	var info unix.Sysinfo_t
	if err := unix.Sysinfo(&info); err != nil {
		return 0
	}
	return int64(info.Totalram) * int64(info.Unit)
}
