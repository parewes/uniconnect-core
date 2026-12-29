package stream

// KCP has the options of kcpSettings; zero means the usual value.
type KCP struct {
	MTU    int `json:"mtu,omitempty"`    // 1350
	TTI    int `json:"tti,omitempty"`    // milliseconds between two looks at what is lost, 50
	Up     int `json:"up,omitempty"`     // megabytes per second, 5
	Down   int `json:"down,omitempty"`   // 20
	Times  int `json:"times,omitempty"`  // the window for sending is so many times bigger, 1
	Buffer int `json:"buffer,omitempty"` // bytes that wait for an acknowledgement, 2 MB
	// Masks hide what the packets are. The first is next to the data, the last is what everybody sees.
	Masks []KCPMask `json:"masks,omitempty"`
}

// KCPMask is a header in front of a packet or, without one, a cipher over it: AES with the password, or a checksum with a
// simple XOR if there is none.
type KCPMask struct {
	Header string `json:"header,omitempty"` // dns, dtls, srtp, utp, wechat, wireguard
	Value  string `json:"value,omitempty"`  // dns: the name asked for; without a header: the password
}
