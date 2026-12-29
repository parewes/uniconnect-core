// Package tlsx is the only TLS client of the engine: plain TLS, TLS that looks like a browser (uTLS) and REALITY.
package tlsx

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"

	utls "github.com/refraction-networking/utls"
)

// Config describes the TLS layer of one server.
type Config struct {
	ServerName  string
	ALPN        []string
	Fingerprint string // chrome, firefox, safari, ios, android, edge, 360, qq, random, randomized; empty: Go's own
	Insecure    bool   // accept any certificate
	// PinnedSHA256: the certificate of the server must have one of these hashes. Replaces the usual check.
	PinnedSHA256 [][]byte
	RootCAs      *x509.CertPool
	Reality      *Reality
	// HTTP1 offers only http/1.1, whatever the browser would offer: WebSocket and HTTPUpgrade need it.
	HTTP1 bool
	// SignHello may change the session id, the 32 bytes at SessionIDAt of a finished ClientHello: ShadowTLS 3 signs it there.
	SignHello func(hello []byte)
	// SmallKeys offers no post-quantum key: the hello then fits into one packet. ShadowTLS 2 and some old servers need it.
	SmallKeys bool
	// TLS12 forbids TLS 1.3.
	TLS12 bool
	ECH   *ECH
}

// SessionIDAt is where the session id is in every ClientHello (without the header of the record).
const SessionIDAt = 39

// HandshakeTimeout applies when the context has no deadline of its own.
const HandshakeTimeout = 15 * time.Second

// Conn is a finished TLS connection.
type Conn interface {
	net.Conn
	NetConn() net.Conn
	// Protocol is what ALPN has chosen ("" if nothing).
	Protocol() string
	// Version is tls.VersionTLS13 and so on.
	Version() uint16
}

type stdConn struct{ *tls.Conn }

func (c stdConn) Protocol() string { return c.ConnectionState().NegotiatedProtocol }
func (c stdConn) Version() uint16  { return c.ConnectionState().Version }

// uConn does not send close_notify: browsers just drop the connection.
type uConn struct{ *utls.UConn }

func (c uConn) Protocol() string { return c.ConnectionState().NegotiatedProtocol }
func (c uConn) Version() uint16  { return c.ConnectionState().Version }
func (c uConn) Close() error     { return c.NetConn().Close() }

var fingerprints = map[string]utls.ClientHelloID{
	"chrome":     utls.HelloChrome_Auto,
	"firefox":    utls.HelloFirefox_Auto,
	"safari":     utls.HelloSafari_Auto,
	"ios":        utls.HelloIOS_Auto,
	"android":    utls.HelloAndroid_11_OkHttp,
	"edge":       utls.HelloEdge_Auto,
	"360":        utls.Hello360_Auto,
	"qq":         utls.HelloQQ_Auto,
	"random":     utls.HelloChrome_Auto,
	"randomized": utls.HelloRandomizedALPN,
}

// smallKeys are the last versions of the browsers without post-quantum keys.
var smallKeys = map[string]utls.ClientHelloID{
	utls.HelloChrome_Auto.Client:  utls.HelloChrome_120,
	utls.HelloFirefox_Auto.Client: utls.HelloFirefox_120,
	utls.HelloSafari_Auto.Client:  utls.HelloSafari_16_0,
}

func fingerprint(name string) (utls.ClientHelloID, error) {
	id, ok := fingerprints[strings.ToLower(name)]
	if !ok {
		return id, fmt.Errorf("tls: unknown fingerprint %q", name)
	}
	return id, nil
}

// Check reports mistakes in the config before anything is dialed.
func (c *Config) Check() error {
	if c.Fingerprint != "" {
		if _, err := fingerprint(c.Fingerprint); err != nil {
			return err
		}
	}
	for _, p := range c.PinnedSHA256 {
		if len(p) != sha256.Size {
			return errors.New("tls: a pinned certificate hash must be 32 bytes")
		}
	}
	if c.ECH != nil && (c.Reality != nil || c.TLS12 || c.SignHello != nil) {
		return errors.New("tls: ECH works neither with REALITY nor with ShadowTLS nor without TLS 1.3")
	}
	if c.Reality != nil {
		return c.Reality.check()
	}
	return nil
}

// verify is used instead of the usual check when certificates are pinned.
func (c *Config) verify(raw [][]byte, _ [][]*x509.Certificate) error {
	if len(raw) > 0 {
		sum := sha256.Sum256(raw[0]) // only the server's own certificate: a pinned chain member would prove nothing here
		if slices.ContainsFunc(c.PinnedSHA256, func(p []byte) bool { return string(p) == string(sum[:]) }) {
			return nil
		}
	}
	return errors.New("tls: the certificate of the server is not the pinned one")
}

// Hidden is Standard with the keys of ECH in it. They may have to be asked for.
func (c *Config) Hidden(ctx context.Context) (*tls.Config, error) {
	t := c.Standard()
	if c.ECH == nil {
		return t, nil
	}
	var err error
	t.EncryptedClientHelloConfigList, err = c.ECH.list(ctx, c.ServerName)
	return t, err
}

// Refused must see the error of every handshake: the keys of ECH may have changed.
func (c *Config) Refused(err error) {
	var std *tls.ECHRejectionError
	var browser *utls.ECHRejectionError
	if c.ECH != nil && (errors.As(err, &std) || errors.As(err, &browser)) {
		c.ECH.wrong()
	}
}

// Standard is the config as crypto/tls has it: QUIC and the plain client use it.
func (c *Config) Standard() *tls.Config {
	t := &tls.Config{ServerName: c.ServerName, NextProtos: c.ALPN, InsecureSkipVerify: c.Insecure, RootCAs: c.RootCAs}
	if c.HTTP1 {
		t.NextProtos = []string{"http/1.1"}
	}
	if len(c.PinnedSHA256) > 0 {
		t.InsecureSkipVerify, t.VerifyPeerCertificate = true, c.verify
	}
	if c.SmallKeys {
		t.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384}
	}
	if c.TLS12 {
		t.MaxVersion = tls.VersionTLS12
	}
	return t
}

// Client performs the handshake over conn. On an error conn is closed.
func (c *Config) Client(ctx context.Context, conn net.Conn) (Conn, error) {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, HandshakeTimeout)
		defer cancel()
	}
	var out Conn
	var err error
	switch {
	case c.Reality != nil:
		out, err = c.reality(ctx, conn)
	case c.Fingerprint != "":
		out, err = c.browser(ctx, conn)
	default:
		var cfg *tls.Config
		if cfg, err = c.Hidden(ctx); err != nil {
			break
		}
		t := tls.Client(conn, cfg)
		out, err = stdConn{t}, t.HandshakeContext(ctx)
	}
	if err != nil {
		c.Refused(err)
		_ = conn.Close()
		return nil, err
	}
	return out, nil
}

func (c *Config) browser(ctx context.Context, conn net.Conn) (Conn, error) {
	id, err := fingerprint(c.Fingerprint)
	if err != nil {
		return nil, err
	}
	cfg := &utls.Config{ServerName: c.ServerName, NextProtos: c.ALPN, InsecureSkipVerify: c.Insecure, RootCAs: c.RootCAs,
		DynamicRecordSizingDisabled: true}
	if len(c.PinnedSHA256) > 0 {
		cfg.InsecureSkipVerify, cfg.VerifyPeerCertificate = true, c.verify
	}
	if c.ECH != nil {
		if cfg.EncryptedClientHelloConfigList, err = c.ECH.list(ctx, c.ServerName); err != nil {
			return nil, err
		}
		if c.HTTP1 { // the hello inside takes it from here
			cfg.NextProtos = []string{"http/1.1"}
		}
	}
	if c.SmallKeys {
		if small, ok := smallKeys[id.Client]; ok {
			id = small
		}
	}
	u := utls.UClient(conn, cfg, id)
	if c.HTTP1 {
		if err := offerHTTP1(u); err != nil {
			return nil, err
		}
	}
	if c.SignHello != nil {
		if err := u.BuildHandshakeState(); err != nil {
			return nil, err
		}
		hello := u.HandshakeState.Hello
		if len(hello.Raw) < SessionIDAt+32 || len(hello.SessionId) != 32 {
			return nil, errors.New("tls: unexpected ClientHello")
		}
		c.SignHello(hello.Raw)
		copy(hello.SessionId, hello.Raw[SessionIDAt:])
	}
	err = u.HandshakeContext(ctx)
	forget(u)
	return uConn{u}, err
}

// forget drops what only the handshake needed: the keys and the hello of a browser are thirty kilobytes, and an open connection
// would keep them.
func forget(u *utls.UConn) {
	u.HandshakeState = utls.PubClientHandshakeState{}
	u.Extensions = nil
}

// offerHTTP1 rewrites the ALPN of a browser hello. ALPS goes too: it is about HTTP/2 and Chrome does not send it
// when only http/1.1 is offered.
func offerHTTP1(u *utls.UConn) error {
	if err := u.BuildHandshakeState(); err != nil {
		return err
	}
	u.Extensions = slices.DeleteFunc(u.Extensions, func(e utls.TLSExtension) bool {
		switch x := e.(type) {
		case *utls.ALPNExtension:
			x.AlpnProtocols = []string{"http/1.1"}
		case *utls.ApplicationSettingsExtension, *utls.ApplicationSettingsExtensionNew:
			return true
		}
		return false
	})
	return u.BuildHandshakeState()
}
