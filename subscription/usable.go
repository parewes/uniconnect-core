package subscription

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/config"
	"github.com/parewes/uniconnect-core/v2/uni/route"
)

// supported says why the core cannot use a server; nil: it can. Nothing is dialed: the server is only made and thrown away,
// so the answer is that of the core itself and not of a second list of protocols.
func supported(s config.Server) error {
	o, err := s.Build(&uni.Direct{}, config.Env{})
	if err != nil {
		return err
	}
	return o.Close()
}

// OnlyUsable leaves out the servers that this build of the core does not have, and says which and why. Otherwise one such server would
// make the whole config wrong.
func (a *Answer) OnlyUsable() {
	gone := map[string]bool{}
	why := map[string][]string{} // reason: names
	a.Servers = slices.DeleteFunc(a.Servers, func(s config.Server) bool {
		err := supported(s)
		if err != nil {
			gone[s.ID] = true
			why[err.Error()] = append(why[err.Error()], title(s))
		}
		return err != nil
	})
	for { // those who go through one that is gone go with it
		n := len(gone)
		a.Servers = slices.DeleteFunc(a.Servers, func(s config.Server) bool {
			if s.Via == "" || !gone[s.Via] {
				return false
			}
			gone[s.ID] = true
			why["the server in front of it is left out"] = append(why["the server in front of it is left out"], title(s))
			return true
		})
		if len(gone) == n {
			break
		}
	}
	if len(gone) == 0 {
		return
	}
	for _, reason := range slices.Sorted(maps.Keys(why)) {
		names := why[reason]
		more := ""
		if len(names) > 5 {
			more = fmt.Sprintf(" and %d more", len(names)-5)
			names = names[:5]
		}
		a.Warnings = append(a.Warnings, fmt.Sprintf("left out: %s%s: %s", strings.Join(names, ", "), more, reason))
	}
	for n := -1; n != len(gone); { // an empty group is gone too, and with it the groups made only of such ones
		n = len(gone)
		a.Groups = slices.DeleteFunc(a.Groups, func(g Group) bool {
			left := slices.DeleteFunc(slices.Clone(g.Members), func(m string) bool { return gone[m] })
			if len(left) == 0 || len(left) == 1 && left[0] == route.Direct && len(g.Members) > 1 {
				gone[g.ID] = true
				return true
			}
			return false
		})
	}
	for i := range a.Groups {
		g := &a.Groups[i]
		g.Members = slices.DeleteFunc(slices.Clone(g.Members), func(m string) bool { return gone[m] })
		if gone[g.Default] {
			g.Default = ""
		}
	}
	if len(a.Servers) == 0 && a.Error == "" {
		a.Error = "there are no servers that this build of UniConnect Core can use"
		if len(why) == 1 {
			for reason := range why {
				a.Error = reason
			}
		}
	}
}

func title(s config.Server) string {
	if s.Name != "" {
		return s.Name
	}
	return s.ID
}
