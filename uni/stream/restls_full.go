//go:build full

package stream

import (
	"context"
	"errors"
	"fmt"
	"net"

	restls "github.com/metacubex/restls-client-go"
)

// ---------- restls: the library of its authors, it is a TLS client of its own ----------

func (s *Stream) restls() (func(context.Context, net.Conn) (net.Conn, error), error) {
	t := s.cfg.TLS
	if t == nil || s.cfg.Password == "" {
		return nil, errors.New("restls: a site to borrow (sni) and a password are needed")
	}
	name := t.Fingerprint
	if name == "" {
		name = "chrome"
	}
	if len(t.PinnedSHA256) > 0 {
		return nil, errors.New("restls: the hash of a certificate is not supported")
	}
	cfg, err := restls.NewRestlsConfig(t.ServerName, s.cfg.Password, s.cfg.Hint, s.cfg.Script, name)
	if err != nil {
		return nil, fmt.Errorf("restls: %w", err)
	}
	cfg.InsecureSkipVerify, cfg.RootCAs = t.Insecure, t.RootCAs
	return func(ctx context.Context, c net.Conn) (net.Conn, error) {
		id := restls.HelloChrome_Auto
		if p := cfg.ClientID.Load(); p != nil {
			id = *p
		}
		u := restls.UClient(c, cfg.Clone(), id)
		return u, u.HandshakeContext(ctx)
	}, nil
}
