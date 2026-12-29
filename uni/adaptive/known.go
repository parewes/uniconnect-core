package adaptive

// Known are the services with links to check: what a program of the service opens first.
var Known = map[string]Service{
	"discord": {Probes: []string{"https://discord.com/", "https://gateway.discord.gg/", "https://cdn.discordapp.com/"}, Quic: true, Voice: true},
	"roblox":  {Probes: []string{"https://www.roblox.com/", "https://setup.rbxcdn.com/"}},
	"spotify": {Probes: []string{"https://open.spotify.com/", "https://i.scdn.co/"}},
	"youtube": {Probes: []string{"https://www.youtube.com/", "https://i.ytimg.com/generate_204", "https://redirector.googlevideo.com/generate_204"}, Quic: true},
}

// Control are sites that open everywhere: if none of them does, there is no internet.
var Control = []string{"https://www.google.com/generate_204", "https://ya.ru/"}
