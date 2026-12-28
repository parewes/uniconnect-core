package stream

import (
	"bufio"
	"context"
	"errors"
	"io"
	"maps"
	mrand "math/rand/v2"
	"net"
	"slices"
	"strings"

	"github.com/parewes/uniconnect-core/v2/uni/browser"
	"github.com/parewes/uniconnect-core/v2/uni/wire"
)

// HTTPHeader is the request that V2Ray and Xray put before the first data of a plain TCP connection ("header": {"type":
// "http"}). After it and the answer of the server the bytes go as they are.
type HTTPHeader struct {
	Method  string `json:"method,omitempty"`  // GET
	Version string `json:"version,omitempty"` // 1.1
	// Paths and the values of a header: one of them is taken for every connection.
	Paths   []string            `json:"paths,omitempty"`
	Headers map[string][]string `json:"headers,omitempty"` // empty: those of a browser
}

const mostHeader = 8192

func (h *HTTPHeader) check() error {
	clean := func(s string) bool { return !strings.ContainsAny(s, "\r\n") }
	ok := clean(h.Method) && clean(h.Version) && !slices.ContainsFunc(h.Paths, func(s string) bool { return !clean(s) || strings.Contains(s, " ") })
	for k, values := range h.Headers {
		ok = ok && k != "" && clean(k) && !slices.ContainsFunc(values, func(s string) bool { return !clean(s) })
	}
	if !ok {
		return errors.New("the HTTP header of the config has a line break in it")
	}
	return nil
}

func one(list []string) string {
	if len(list) == 0 {
		return ""
	}
	return list[mrand.IntN(len(list))]
}

func (h *HTTPHeader) request() []byte {
	pick := func(s, def string) string {
		if s == "" {
			return def
		}
		return s
	}
	b := []byte(pick(h.Method, "GET") + " " + pick(one(h.Paths), "/") + " HTTP/" + pick(h.Version, "1.1") + "\r\n")
	headers := h.Headers
	if len(headers) == 0 {
		headers = map[string][]string{"Host": {"www.baidu.com", "www.bing.com"}, "User-Agent": {browser.UserAgent()}, "Accept-Encoding": {"gzip, deflate"},
			"Connection": {"keep-alive"}, "Pragma": {"no-cache"}}
	}
	for _, k := range slices.Sorted(maps.Keys(headers)) { // the order of Xray
		b = append(b, k+": "+one(headers[k])+"\r\n"...)
	}
	return append(b, "\r\n"...)
}

// readAhead is a connection with a reader that stays in front of it.
type readAhead struct {
	net.Conn
	r *bufio.Reader
}

func (c readAhead) Read(p []byte) (int, error) { return c.r.Read(p) }
func (c readAhead) CloseWrite() error          { return wire.CloseWrite(c.Conn) }

// httpHeader is the transport "http-header".
func (s *Stream) httpHeader(ctx context.Context) (net.Conn, error) {
	c, err := s.connect(ctx)
	if err != nil {
		return nil, err
	}
	r := bufio.NewReader(c)
	return wire.NewHeadConn(readAhead{c, r}, s.cfg.Header.request(), func(io.Reader) error {
		for n := 0; n < mostHeader; {
			line, err := r.ReadSlice('\n')
			if err != nil {
				if err == io.EOF {
					err = io.ErrUnexpectedEOF
				}
				return err
			}
			if n += len(line); len(line) <= 2 && strings.TrimRight(string(line), "\r\n") == "" {
				return nil
			}
		}
		return errors.New("the HTTP answer of the server is too long")
	}), nil
}
