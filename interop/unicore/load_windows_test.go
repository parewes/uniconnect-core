//go:build load

package unicore

import (
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var memoryInfo = windows.NewLazySystemDLL("psapi.dll").NewProc("GetProcessMemoryInfo")

func usageOf(pid int) (u usage, err error) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_VM_READ, false, uint32(pid))
	if err != nil {
		return
	}
	defer windows.CloseHandle(h)
	var born, ended, kernel, user windows.Filetime
	if err = windows.GetProcessTimes(h, &born, &ended, &kernel, &user); err != nil {
		return
	}
	ticks := func(f windows.Filetime) time.Duration {
		return time.Duration(uint64(f.HighDateTime)<<32|uint64(f.LowDateTime)) * 100
	}
	u.cpu = ticks(kernel) + ticks(user)
	var m struct { // PROCESS_MEMORY_COUNTERS_EX
		size, faults                             uint32
		peak, set, quotaPeakPaged, quotaPaged    uintptr
		quotaPeakOther, quotaOther, page, atPeak uintptr
		private                                  uintptr
	}
	m.size = uint32(unsafe.Sizeof(m))
	if ok, _, e := memoryInfo.Call(uintptr(h), uintptr(unsafe.Pointer(&m)), uintptr(m.size)); ok == 0 {
		return u, e
	}
	u.memory = int64(m.private)
	return
}
