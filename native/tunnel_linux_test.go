//go:build tunnel

package native

import (
	"os/exec"
	"strings"
)

const tableForLog = tableAll

// leftovers of the tunnel in the rules of the system.
func leftovers() string {
	out, _ := exec.Command("ip", "rule").CombinedOutput()
	var left []string
	for line := range strings.Lines(string(out)) {
		if strings.HasPrefix(line, "899") {
			left = append(left, strings.TrimSpace(line))
		}
	}
	return strings.Join(left, "; ")
}
