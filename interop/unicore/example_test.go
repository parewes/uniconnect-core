package unicore_test

import (
	"fmt"
	"log"

	"github.com/parewes/uniconnect-core/v2/interop/unicore"
)

// A local SOCKS/HTTP proxy on 127.0.0.1:10808 that sends everything through an Xray VLESS server.
func Example() {
	config := []byte(`{
	  "inbounds": [{ "type": "mixed", "listen": "127.0.0.1", "listen_port": 10808 }],
	  "outbounds": [
	    { "type": "xray", "tag": "proxy", "outbounds": [{ "protocol": "vless",
	      "settings": { "address": "example.com", "port": 443, "id": "b831381d-6324-4d53-ad4f-8cda48b30811", "encryption": "none" } }] },
	    { "type": "direct", "tag": "direct" }
	  ],
	  "route": { "final": "proxy" }
	}`)
	if err := unicore.Check(config); err != nil {
		log.Fatal(err)
	}
	inst, err := unicore.New(unicore.Options{Config: config})
	if err != nil {
		log.Fatal(err)
	}
	if err := inst.Start(); err != nil {
		log.Fatal(err)
	}
	defer inst.Close()
	fmt.Println("running")
}

// Every protocol of this build, grouped by engine.
func ExampleProtocols() {
	for _, p := range unicore.Protocols() {
		if p.Engine == "uniconnect" && p.Type != "naive" { // that one is of Chrome where the build has its library
			fmt.Println(p.Type)
		}
	}
	// Output:
	// dnstt
	// unblock
	// balance
	// reload
}
