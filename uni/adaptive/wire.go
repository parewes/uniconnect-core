package adaptive

// WireOptions of the place where packets are caught.
type WireOptions struct {
	// Driver is the folder with WinDivert.dll and WinDivert64.sys (Windows).
	Driver string
	// Skip are the numbers of interfaces that are left alone: the TUN of the program itself.
	Skip []uint32
	// Loopback catches packets inside of this machine too. For tests.
	Loopback bool
	// Priority moves the place among other programs with the same driver. For tests.
	Priority int16
}
