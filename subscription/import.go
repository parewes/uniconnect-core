// Package subscription reads what a provider of servers gives: links, configs of Clash, Xray and sing-box, in plain text or
// base64. Whatever is in it becomes servers and groups of UniConnect.
package subscription

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/ghodss/yaml"

	"github.com/parewes/uniconnect-core/v2/uni/config"
	"github.com/parewes/uniconnect-core/v2/uni/importer"
	"github.com/parewes/uniconnect-core/v2/uni/route"
)

const maxServers = 500 // of one subscription

// Request is one link of the owner, or a whole subscription as it was downloaded.
type Request struct {
	ID   string `json:"id"`
	Text string `json:"text"`
	Many bool   `json:"many"` // a subscription: its servers get ids of their own, beginning with this one
}

// Answer is what has been found in it.
type Answer struct {
	ID       string          `json:"id"`
	Format   string          `json:"format,omitempty"` // links | clash | xray | sing-box | openvpn
	Servers  []config.Server `json:"servers"`
	Groups   []Group         `json:"groups"`
	Warnings []string        `json:"warnings"`
	Error    string          `json:"error,omitempty"`
}

// Group of servers that the provider has made, with its name.
type Group struct {
	config.Group
	Name string `json:"name"`
}

// part is what one config of a subscription gave: ids are only known inside of it.
type part struct {
	*importer.Result
	name string // what the provider calls the whole config
	main string // the id that belongs to that name
}

// ImportAll takes a list of requests in JSON.
func ImportAll(raw []byte) ([]Answer, error) {
	var requests []Request
	if err := json.Unmarshal(raw, &requests); err != nil {
		return nil, fmt.Errorf("the requests: %w", err)
	}
	out := make([]Answer, 0, len(requests))
	for _, r := range requests {
		a := Import(r)
		if a.Servers == nil {
			a.Servers = []config.Server{}
		}
		if a.Groups == nil {
			a.Groups = []Group{}
		}
		if a.Warnings == nil {
			a.Warnings = []string{}
		}
		out = append(out, a)
	}
	return out, nil
}

// Import reads one request.
func Import(r Request) Answer {
	a := Answer{ID: r.ID}
	parts, format, err := read(r.Text)
	if err != nil {
		a.Error = err.Error()
		return a
	}
	a.Format = format
	for _, p := range parts {
		a.Warnings = append(a.Warnings, p.Warnings...)
	}
	if !r.Many {
		if len(parts) != 1 || len(parts[0].Servers) != 1 || parts[0].Servers[0].Via != "" {
			a.Error = "this is not one server"
			if len(a.Warnings) > 0 {
				a.Error = strings.Join(a.Warnings, "; ")
			}
			return a
		}
		s := parts[0].Servers[0]
		s.ID = r.ID
		a.Servers = []config.Server{s}
		return a
	}
	a.settle(r.ID, parts)
	if len(a.Servers) == 0 {
		a.Error = "there are no servers that the core knows"
	}
	return a
}

func read(text string) ([]part, string, error) {
	text = strings.TrimSpace(strings.TrimPrefix(text, "\ufeff"))
	for range 2 { // the second time is for what was inside of base64
		switch {
		case text == "":
			return nil, "", errors.New("it is empty")
		case text[0] == '{' || text[0] == '[':
			return readJSON([]byte(text))
		case strings.HasPrefix(text, "proxies:") || strings.Contains(text, "\nproxies:"):
			raw, err := yaml.YAMLToJSON([]byte(text))
			if err != nil {
				return nil, "", errors.New("the YAML is damaged") // the error may have a piece of the text in it
			}
			r, err := importer.ClashJSON(raw)
			if err != nil {
				return nil, "", err
			}
			return []part{{Result: r}}, "clash", nil
		case importer.LooksLikeOVPN(text):
			r, err := importer.OVPN(text)
			if err != nil {
				return nil, "", err
			}
			return []part{{Result: r}}, "openvpn", nil
		case strings.Contains(text, "://"):
			r := importer.Links(text)
			for i := range r.Servers {
				if r.Servers[i].Name == "" { // its id is only the number of the line
					r.Servers[i].Name = r.Servers[i].Address
				}
			}
			return []part{{Result: r}}, "links", nil
		}
		raw, err := config.Base64(strings.Join(strings.Fields(text), ""))
		if err != nil {
			break
		}
		text = strings.TrimSpace(string(raw))
	}
	return nil, "", errors.New("neither links nor a config of Clash, Xray or sing-box")
}

// readJSON takes one config or a list of them: a JSON subscription of Xray is a list of whole configs.
func readJSON(raw []byte) ([]part, string, error) {
	list := []json.RawMessage{raw}
	if raw[0] == '[' {
		list = nil
		if err := json.Unmarshal(raw, &list); err != nil {
			return nil, "", errors.New("the JSON is damaged")
		}
	}
	var parts []part
	format := ""
	for i, one := range list {
		var head struct {
			Remarks   string          `json:"remarks"`
			Proxies   json.RawMessage `json:"proxies"`
			Endpoints json.RawMessage `json:"endpoints"`
			Outbounds []struct {
				Protocol string `json:"protocol"`
			} `json:"outbounds"`
			Type   string `json:"type"`
			Server string `json:"server"`
		}
		if err := json.Unmarshal(one, &head); err != nil {
			return nil, "", errors.New("the JSON is damaged")
		}
		p := part{name: head.Remarks}
		var err error
		switch {
		case len(head.Proxies) > 0:
			format = "clash"
			p.Result, err = importer.ClashJSON(one)
		case head.Type != "" && head.Server != "": // a bare list of proxies
			format = "clash"
			p.Result, err = importer.ClashJSON([]byte("[" + string(one) + "]"))
		case len(head.Outbounds) > 0 && head.Outbounds[0].Protocol != "":
			format, p.main = "xray", fmt.Sprintf("config%d", i)
			p.Result, err = importer.Xray(one, p.main)
		case len(head.Outbounds) > 0 || len(head.Endpoints) > 0:
			format = "sing-box"
			p.Result, err = importer.Core(one)
		default:
			continue
		}
		if err != nil {
			return nil, "", err
		}
		parts = append(parts, p)
	}
	if len(parts) == 0 {
		return nil, "", errors.New("there are no servers in this JSON")
	}
	return parts, format, nil
}

// settle gives the servers and groups ids that rules can name. An id comes from what the server is, not from its name or
// place, so it stays the same when the provider renames the servers or puts them in another order.
func (a *Answer) settle(prefix string, parts []part) {
	used := map[string]bool{}
	fresh := func(what []byte) string {
		sum := sha256.Sum256(what)
		base := prefix + "-" + hex.EncodeToString(sum[:4])
		id := base
		for n := 2; used[id]; n++ {
			id = fmt.Sprintf("%s-%d", base, n)
		}
		used[id] = true
		return id
	}
	for _, p := range parts {
		ids := map[string]string{}
		if len(a.Servers)+len(p.Servers) > maxServers {
			a.Warnings = append(a.Warnings, fmt.Sprintf("only the first %d servers are taken", maxServers))
			p.Servers = p.Servers[:maxServers-len(a.Servers)]
		}
		servers := make([]config.Server, 0, len(p.Servers))
		for _, s := range p.Servers {
			bare := s
			bare.ID, bare.Name, bare.Via = "", "", ""
			what, err := json.Marshal(bare)
			if err != nil {
				a.Warnings = append(a.Warnings, "a server is left out: "+err.Error())
				continue
			}
			id := fresh(what)
			if ids[s.ID] == "" {
				ids[s.ID] = id
			}
			if s.Name == "" {
				s.Name = s.ID
				if s.ID == p.main && p.name != "" {
					s.Name = p.name
				}
			}
			s.ID = id
			servers = append(servers, s)
		}
		for _, s := range servers {
			if s.Via != "" {
				if s.Via = ids[s.Via]; s.Via == "" {
					a.Warnings = append(a.Warnings, "a server is left out: it goes through another one that is not here")
					continue
				}
			}
			a.Servers = append(a.Servers, s)
		}
		// all ids of groups first: a group may have another group in it
		for _, g := range p.Groups {
			name := g.ID
			if g.ID == p.main && p.name != "" {
				name = p.name
			}
			ids[g.ID] = fresh([]byte("group " + name))
		}
		for _, g := range p.Groups {
			made := Group{Group: g, Name: g.ID}
			if g.ID == p.main && p.name != "" {
				made.Name = p.name
			}
			made.ID, made.Default, made.Members = ids[g.ID], ids[g.Default], nil
			if g.Type == "least-load" { // the importer knows it, the format of version 3 does not
				made.Type = "balance"
				a.Warnings = append(a.Warnings, "a balancer picks among all of its servers, not among the least loaded")
			}
			for _, m := range g.Members {
				if id := ids[m]; id != "" {
					made.Members = append(made.Members, id)
				} else if m == route.Direct {
					made.Members = append(made.Members, m)
				}
			}
			if len(made.Members) > 0 {
				a.Groups = append(a.Groups, made)
			}
		}
	}
}
