// Package ssh carries connections through an SSH server the way "ssh -D" does. The protocol itself is golang.org/x/crypto/ssh.
package ssh

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/quicx"
	"github.com/parewes/uniconnect-core/v2/uni/wire"
)

type Config struct {
	Server     uni.Target
	Username   string // root by default
	Password   string
	PrivateKey string // PEM
	Passphrase string // of the key
	// HostKeys are the keys the server may have, like in known_hosts: "ssh-ed25519 AAAA…". Without them the first one it
	// shows is believed, and another one later on is not.
	HostKeys      []string
	ClientVersion string
}

const (
	version   = "SSH-2.0-OpenSSH_9.9"
	keepalive = 30 * time.Second
)

type client struct {
	c      Config
	via    uni.Dialer
	auth   []ssh.AuthMethod
	keys   [][]byte
	shared quicx.Shared[*session]

	mu   sync.Mutex
	seen []byte
}

func New(c Config, via uni.Dialer) (uni.Outbound, error) {
	s := &client{c: c, via: via}
	if s.c.Username == "" {
		s.c.Username = "root"
	}
	if s.c.ClientVersion == "" {
		s.c.ClientVersion = version
	}
	if c.PrivateKey != "" {
		var key ssh.Signer
		var err error
		if c.Passphrase == "" {
			key, err = ssh.ParsePrivateKey([]byte(c.PrivateKey))
		} else {
			key, err = ssh.ParsePrivateKeyWithPassphrase([]byte(c.PrivateKey), []byte(c.Passphrase))
		}
		if err != nil {
			return nil, fmt.Errorf("ssh: private key: %w", err)
		}
		s.auth = append(s.auth, ssh.PublicKeys(key))
	}
	if c.Password != "" {
		s.auth = append(s.auth, ssh.Password(c.Password), ssh.KeyboardInteractive(func(_, _ string, questions []string, _ []bool) ([]string, error) {
			answers := make([]string, len(questions)) // servers that ask for the password this way
			for i := range answers {
				answers[i] = c.Password
			}
			return answers, nil
		}))
	}
	if len(s.auth) == 0 {
		return nil, errors.New("ssh: neither a password nor a key")
	}
	for _, line := range c.HostKeys {
		key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
		if err != nil {
			return nil, fmt.Errorf("ssh: host key: %w", err)
		}
		s.keys = append(s.keys, key.Marshal())
	}
	s.shared.Open = s.open
	return s, nil
}

func (s *client) check(_ string, _ net.Addr, key ssh.PublicKey) error {
	raw := key.Marshal()
	s.mu.Lock()
	defer s.mu.Unlock()
	known := s.keys
	if len(known) == 0 && s.seen != nil {
		known = [][]byte{s.seen}
	}
	for _, k := range known {
		if bytes.Equal(k, raw) {
			return nil
		}
	}
	if len(known) > 0 {
		return fmt.Errorf("ssh: this is not the server, its key is %s %s", key.Type(), base64.StdEncoding.EncodeToString(raw))
	}
	s.seen = raw
	return nil
}

type session struct {
	*ssh.Client
	done chan struct{}
}

func (s *session) Alive() bool {
	select {
	case <-s.done:
		return false
	default:
		return true
	}
}

// failing closes the connection when a write fails: the library only remembers the error, and the session would seem alive.
type failing struct{ net.Conn }

func (c failing) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if err != nil {
		_ = c.Conn.Close()
	}
	return n, err
}

func (s *client) open(ctx context.Context) (*session, error) {
	conn, err := s.via.DialTCP(ctx, s.c.Server)
	if err != nil {
		return nil, err
	}
	cfg := &ssh.ClientConfig{User: s.c.Username, Auth: s.auth, ClientVersion: s.c.ClientVersion, HostKeyCallback: s.check}
	if len(s.keys) > 0 {
		for _, k := range s.keys { // ask for the kind of key that is known: a server has several
			if key, err := ssh.ParsePublicKey(k); err == nil {
				cfg.HostKeyAlgorithms = append(cfg.HostKeyAlgorithms, algorithms(key.Type())...)
			}
		}
	}
	x := &session{done: make(chan struct{})}
	if err := wire.Handshake(ctx, conn, func() error {
		c, channels, requests, err := ssh.NewClientConn(failing{conn}, s.c.Server.String(), cfg)
		if err == nil {
			x.Client = ssh.NewClient(c, channels, requests)
		}
		return err
	}); err != nil {
		return nil, err
	}
	go func() {
		_ = x.Wait()
		close(x.done)
		_ = x.Client.Close()
	}()
	go x.keep()
	return x, nil
}

func algorithms(kind string) []string {
	if kind == ssh.KeyAlgoRSA {
		return []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA}
	}
	return []string{kind}
}

// keep finds out that the server is gone: TCP alone may not notice it for a quarter of an hour.
func (s *session) keep() {
	t := time.NewTicker(keepalive)
	defer t.Stop()
	for {
		select {
		case <-s.done:
			return
		case <-t.C:
		}
		late := time.AfterFunc(keepalive/2, func() { _ = s.Client.Close() })
		_, _, err := s.SendRequest("keepalive@openssh.com", true, nil)
		if late.Stop(); err != nil {
			_ = s.Client.Close()
			return
		}
	}
}

func (s *client) DialTCP(ctx context.Context, to uni.Target) (net.Conn, error) {
	x, err := s.shared.Get(ctx)
	if err != nil {
		return nil, err
	}
	c, err := x.DialContext(ctx, "tcp", to.String())
	if err != nil {
		return nil, err
	}
	return &conn{Conn: c}, nil
}

func (s *client) ListenUDP(context.Context, uni.Target) (uni.PacketConn, error) {
	return nil, uni.ErrNoUDP
}

func (s *client) Reset()       { s.shared.Reset() }
func (s *client) Close() error { return s.shared.Close() }

// conn is a channel of SSH. The library has no deadlines for it.
type conn struct {
	net.Conn
	limit wire.Limit
}

func (c *conn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	return n, c.limit.Wrap(err)
}

func (c *conn) CloseWrite() error { return wire.CloseWrite(c.Conn) }

func (c *conn) SetDeadline(t time.Time) error      { return c.SetReadDeadline(t) }
func (c *conn) SetWriteDeadline(_ time.Time) error { return nil }
func (c *conn) SetReadDeadline(t time.Time) error {
	c.limit.Set(t, func() { _ = c.Conn.Close() })
	return nil
}
