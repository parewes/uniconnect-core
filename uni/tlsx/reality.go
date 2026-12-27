package tlsx

// REALITY client. The protocol is by RPRX (XTLS); the exchange below follows transport/internet/reality of
// Xray-core (MPL-2.0).
//
// The client hides a proof that it knows the server's public key in the session id of an ordinary browser hello.
// The server answers with a certificate whose signature is an HMAC under the shared key: only the real server can make
// it. A real certificate instead means that somebody else has answered (the hello went to the site REALITY borrows).

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"strings"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"
)

// Reality are the REALITY parameters of a server.
type Reality struct {
	PublicKey []byte // X25519, 32 bytes
	ShortID   []byte // up to 8 bytes
	MLDSA65   []byte // optional post-quantum key that also signs the certificate
	SpiderX   string // page to visit when a real certificate comes back
}

// The version the server sees. Servers may set a minimum (minClientVer), so it is that of the Xray-core whose
// protocol this file implements.
var realityVersion = [3]byte{26, 12, 22}

var errRealCertificate = errors.New("reality: got the real certificate of the site: wrong key or short id, or the connection was redirected")

func (r *Reality) check() error {
	if len(r.PublicKey) != 32 {
		return errors.New("reality: the public key must be 32 bytes")
	}
	if len(r.ShortID) > 8 {
		return errors.New("reality: the short id must be at most 8 bytes")
	}
	if len(r.MLDSA65) > 0 {
		if _, err := mldsa.NewPublicKey(mldsa.MLDSA65(), r.MLDSA65); err != nil {
			return errors.New("reality: bad ML-DSA-65 key")
		}
	}
	return nil
}

func (c *Config) reality(ctx context.Context, conn net.Conn) (Conn, error) {
	r := c.Reality
	name := c.Fingerprint
	if name == "" {
		name = "chrome"
	}
	id, err := fingerprint(name)
	if err != nil {
		return nil, err
	}
	var (
		u        *utls.UConn
		authKey  []byte
		verified bool
	)
	u = utls.UClient(conn, &utls.Config{
		ServerName: c.ServerName, InsecureSkipVerify: true, SessionTicketsDisabled: true, DynamicRecordSizingDisabled: true,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			var err error
			verified, err = r.verify(u, authKey, raw, c.ServerName, c.RootCAs)
			return err
		},
	}, id)
	if err := u.BuildHandshakeState(); err != nil {
		return nil, err
	}
	hello := u.HandshakeState.Hello
	const at = 39 // where the session id is in every ClientHello
	if len(hello.Raw) < at+32 {
		return nil, errors.New("reality: unexpected ClientHello")
	}
	hello.SessionId = make([]byte, 32)
	copy(hello.Raw[at:], hello.SessionId) // the hello is authenticated with zeros in this place
	copy(hello.SessionId, realityVersion[:])
	binary.BigEndian.PutUint32(hello.SessionId[4:], uint32(time.Now().Unix()))
	copy(hello.SessionId[8:], r.ShortID)

	server, err := ecdh.X25519().NewPublicKey(r.PublicKey)
	if err != nil {
		return nil, err
	}
	keys := u.HandshakeState.State13.KeyShareKeys
	if keys == nil {
		return nil, errors.New("reality: fingerprint " + name + " has no TLS 1.3")
	}
	own := keys.Ecdhe
	if own == nil {
		own = keys.MlkemEcdhe
	}
	if own == nil {
		return nil, errors.New("reality: fingerprint " + name + " has no X25519 key")
	}
	shared, err := own.ECDH(server)
	if err != nil {
		return nil, err
	}
	if authKey, err = hkdf.Key(sha256.New, shared, hello.Random[:20], "REALITY", 32); err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(authKey)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	aead.Seal(hello.SessionId[:0], hello.Random[20:], hello.SessionId[:16], hello.Raw)
	copy(hello.Raw[at:], hello.SessionId)

	if err := u.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	if !verified {
		visit(u, c.ServerName, r.SpiderX)
		return nil, errRealCertificate
	}
	return uConn{u}, nil
}

// verify says whether the certificate was made by the REALITY server. If not, it still has to be a valid one for name.
func (r *Reality) verify(u *utls.UConn, authKey []byte, raw [][]byte, name string, roots *x509.CertPool) (bool, error) {
	if len(raw) == 0 {
		return false, errors.New("reality: no certificate")
	}
	certs := make([]*x509.Certificate, len(raw))
	for i, der := range raw {
		var err error
		if certs[i], err = x509.ParseCertificate(der); err != nil {
			return false, err
		}
	}
	if pub, ok := certs[0].PublicKey.(ed25519.PublicKey); ok {
		h := hmac.New(sha512.New, authKey)
		h.Write(pub)
		if hmac.Equal(h.Sum(nil), certs[0].Signature) {
			if len(r.MLDSA65) == 0 {
				return true, nil
			}
			key, err := mldsa.NewPublicKey(mldsa.MLDSA65(), r.MLDSA65)
			if err == nil && len(certs[0].Extensions) > 0 {
				h.Write(u.HandshakeState.Hello.Raw)
				h.Write(u.HandshakeState.ServerHello.Raw)
				if mldsa.Verify(key, h.Sum(nil), certs[0].Extensions[0].Value, nil) == nil {
					return true, nil
				}
			}
		}
	}
	opts := x509.VerifyOptions{DNSName: name, Roots: roots, Intermediates: x509.NewCertPool()}
	for _, cert := range certs[1:] {
		opts.Intermediates.AddCert(cert)
	}
	_, err := certs[0].Verify(opts)
	return false, err
}

// visit makes the failed connection look like a page view instead of a client that hangs up right after the handshake.
func visit(c net.Conn, host, path string) {
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	t := &http2.Transport{}
	cc, err := t.NewClientConn(c)
	if err != nil {
		return
	}
	req, err := http.NewRequest(http.MethodGet, "https://"+host+path, nil)
	if err != nil {
		return
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36")
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	req.AddCookie(&http.Cookie{Name: "padding", Value: string(bytes.Repeat([]byte("0"), 30+rand.IntN(70)))})
	resp, err := cc.RoundTrip(req)
	if err != nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	_ = resp.Body.Close()
}
