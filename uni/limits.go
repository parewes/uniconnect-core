package uni

// How much of what comes in may wait for a slow program. A window is also a limit of the speed: one window per round trip.
// They are read when a connection to a server is opened. SaveMemory makes them small.
var (
	StreamWindow uint64 = 8 << 20 // QUIC, of one stream
	ConnWindow   uint64 = 20 << 20

	HTTPStreamWindow        = 0 // HTTP/2: what its library thinks right
	HTTPConnWindow          = 0
	HTTPFrame        uint32 = 0 // of an upload: as much as the server takes

	PostSize = 0 // XHTTP: of one packet of an upload, 0: as the config says
	Posts    = 8 // and so many of them at once. Servers keep up to 30 that came out of order

	udpBuffer = 7 << 20 // of a socket, in the memory of the system
)

// SaveMemory is for a router that has tens of megabytes for everything. 4 MiB per round trip are 320 Mbit/s at 100 ms. It has
// to be called before the first server is built.
func SaveMemory() {
	StreamWindow, ConnWindow = 2<<20, 4<<20
	HTTPStreamWindow, HTTPConnWindow, HTTPFrame = 2<<20, 4<<20, 16<<10
	PostSize, Posts = 512<<10, 4
	udpBuffer = 1 << 20
}
