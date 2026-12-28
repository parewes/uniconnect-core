package tlsx

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

// ECH hides the name of the site: whoever listens sees only the public name of its host. If the keys cannot be found, the
// connection fails: the name must not go out in the open instead.
type ECH struct {
	List []byte // an ECHConfigList; nil: from DNS
	Name string // the name to ask DNS about; empty: the name of the server
	DNS  string // "https://1.1.1.1/dns-query" or "udp://1.1.1.1"; empty: the DNS of the program
	// Ask finds the list in the record HTTPS of a name.
	Ask func(ctx context.Context, name, dns string) (list []byte, ttl time.Duration, err error)

	mu    sync.Mutex // also held while asking: the others wait for the same answer
	kept  []byte
	until time.Time
}

func (e *ECH) list(ctx context.Context, server string) ([]byte, error) {
	if len(e.List) > 0 {
		return e.List, nil
	}
	if e.Ask == nil {
		return nil, errors.New("tls: there is no DNS to ask for the keys of ECH")
	}
	name := e.Name
	if name == "" {
		name = server
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.kept) > 0 && time.Now().Before(e.until) {
		return e.kept, nil
	}
	list, ttl, err := e.Ask(ctx, name, e.DNS)
	if err == nil && len(list) == 0 {
		err = errors.New("there are none")
	}
	if err != nil {
		return nil, fmt.Errorf("tls: the keys of ECH for %s: %w", name, err)
	}
	e.kept, e.until = list, time.Now().Add(min(max(ttl, time.Minute), 12*time.Hour))
	return list, nil
}

// wrong is called after a server has refused the keys.
func (e *ECH) wrong() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.until = time.Time{}
}
