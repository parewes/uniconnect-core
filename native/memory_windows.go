package native

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

var procMemory = windows.NewLazySystemDLL("kernel32.dll").NewProc("GlobalMemoryStatusEx")

func totalMemory() int64 {
	var m struct { // MEMORYSTATUSEX
		length, load                                                                         uint32
		total, available, totalPage, availablePage, totalVirtual, availableVirtual, extended uint64
	}
	m.length = uint32(unsafe.Sizeof(m))
	if ok, _, _ := procMemory.Call(uintptr(unsafe.Pointer(&m))); ok == 0 {
		return 0
	}
	return int64(m.total)
}
