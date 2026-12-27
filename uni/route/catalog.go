package route

import (
	_ "embed"
	"encoding/json"
	"fmt"
)

// The catalog of UniConnect Desktop: services with their domains, addresses and programs. The program that runs the core
// may bring a newer one in the same format, see ParseCatalog.
//
//go:embed catalog.json
var builtin []byte

// Known is a service of the catalog.
type Known struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Group string `json:"group"` // ai, games, video, …
	Match List   `json:"match"`
	Apps  List   `json:"apps,omitempty"`
}

// Catalog is the services by their ids.
type Catalog map[string]Known

// Builtin is the catalog that comes with the core, in its order.
func Builtin() []Known {
	list, err := ParseCatalog(builtin)
	if err != nil {
		panic(err) // a test reads it
	}
	return list
}

// ParseCatalog reads [{"id": "ai", "items": [{"id": "claude", "name": …, "match": […], "apps": […]}]}].
func ParseCatalog(raw []byte) ([]Known, error) {
	var groups []struct {
		ID    string  `json:"id"`
		Items []Known `json:"items"`
	}
	if err := json.Unmarshal(raw, &groups); err != nil {
		return nil, fmt.Errorf("catalog of services: %w", err)
	}
	var out []Known
	seen := map[string]bool{}
	for _, g := range groups {
		for _, k := range g.Items {
			if k.ID == "" || seen[k.ID] {
				return nil, fmt.Errorf("catalog of services: empty or repeated id %q", k.ID)
			}
			seen[k.ID] = true
			k.Group = g.ID
			out = append(out, k)
		}
	}
	return out, nil
}

// NewCatalog puts lists of services together; a later one replaces the services of an earlier one.
func NewCatalog(lists ...[]Known) Catalog {
	c := Catalog{}
	for _, l := range lists {
		for _, k := range l {
			c[k.ID] = k
		}
	}
	return c
}
