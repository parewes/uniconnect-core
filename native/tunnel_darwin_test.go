//go:build tunnel

package native

import (
	"os/exec"
	"strings"
)

const tableForLog = 0

func (t *tunDevice) interfaceName() string { return t.name }

// leftovers of the tunnel in the settings of the system.
func leftovers() string {
	ask := exec.Command("/usr/sbin/scutil")
	ask.Stdin = strings.NewReader("show " + dnsKey + "\nquit\n")
	out, _ := ask.CombinedOutput()
	if strings.Contains(string(out), "ServerAddresses") {
		return string(out)
	}
	return ""
}
