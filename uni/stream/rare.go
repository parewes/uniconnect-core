package stream

import (
	"context"
	"errors"
	"fmt"
	"net"

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/mux"
)

// rare are the transports that the profile "lite" does without.
func (s *Stream) rare() error {
	switch s.cfg.Type {
	case "obfs-http":
		s.dial = s.over(func(_ context.Context, c net.Conn) (net.Conn, error) {
			return &obfsHTTP{Conn: c, host: s.obfsHost(true)}, nil
		})
	case "obfs-tls":
		s.dial = s.over(func(_ context.Context, c net.Conn) (net.Conn, error) {
			return &obfsTLS{Conn: c, host: s.obfsHost(false)}, nil
		})
	case "shadowtls":
		if err := s.checkShadowTLS(); err != nil {
			return err
		}
		s.dial = s.shadowTLS
	case "restls":
		r, err := s.restls()
		if err != nil {
			return err
		}
		s.dial = s.over(r)
	case "mkcp", "kcp":
		if s.cfg.TLS != nil && s.cfg.TLS.Reality != nil {
			return errors.New("REALITY does not work over mKCP")
		}
		if err := s.cfg.KCP.normalize(); err != nil {
			return err
		}
		if _, err := kcpMasks(s.cfg.KCP.Masks); err != nil {
			return err
		}
		s.dial = s.mkcp
	default:
		return fmt.Errorf("unknown transport %q", s.cfg.Type)
	}
	return nil
}

// inside puts one stream of a multiplexer into the transport.
func (s *Stream) inside() error {
	switch s.cfg.Mux {
	case "":
	case "v2ray", "gost":
		if raw := s.cfg.Type == "" || s.cfg.Type == "raw"; s.cfg.Type != "ws" && s.cfg.Type != "httpupgrade" && !(raw && s.cfg.Mux == "gost") {
			return fmt.Errorf("the multiplexer %s does not go inside of the transport %s", s.cfg.Mux, s.cfg.Type)
		}
		below := s.dial
		s.dial = func(ctx context.Context) (net.Conn, error) {
			c, err := below(ctx)
			if err != nil {
				return nil, err
			}
			if s.cfg.Mux == "v2ray" {
				return mux.NewCool(c, uni.NewTarget("127.0.0.1", 0))
			}
			return gostMux(c, s.cfg.Version)
		}
	default:
		return fmt.Errorf("unknown multiplexer %q", s.cfg.Mux)
	}
	return nil
}
