package policyout

import (
	"strings"

	"golang.org/x/sys/windows"
)

// longPath turns C:\PROGRA~1\GAME.EXE into C:\Program Files\game.exe: Windows gives the path of a program the way the program
// was started, and old launchers use the short names.
func longPath(p string) string {
	if !strings.Contains(p, "~") {
		return p
	}
	from, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return p
	}
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetLongPathName(from, &buf[0], uint32(len(buf)))
	if err != nil || n == 0 || int(n) > len(buf) { // there is no such file: it stays as it is
		return p
	}
	return windows.UTF16ToString(buf[:n])
}
