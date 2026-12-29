package xrayout

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	stdjson "encoding/json"
	"fmt"
	"net"
	"strconv"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// New Xray versions refuse "allowInsecure": true and want "pinnedPeerCertSha256" instead. Panels and
// subscriptions (3x-ui, Marzban, older JSON) still send allowInsecure for servers with self-signed
// certificates, and such a server would simply stop working. We keep it working the safe way:
// before Xray starts we fetch the server certificate once and pin its SHA-256 (trust on first use).
// That is never weaker than allowInsecure, which accepted any certificate on every connection.

type pinTask struct {
	index      int // position in cfgObj["outbounds"]
	host       string
	port       int
	serverName string
}

// dropAllowInsecure removes allowInsecure from one Xray outbound and says whether it was true.
func dropAllowInsecure(out map[string]any) (pinTask, bool) {
	ss, _ := out["streamSettings"].(map[string]any)
	if ss == nil {
		return pinTask{}, false
	}
	ts, _ := ss["tlsSettings"].(map[string]any)
	if ts == nil {
		return pinTask{}, false
	}
	v, present := ts["allowInsecure"]
	if !present {
		return pinTask{}, false
	}
	delete(ts, "allowInsecure")
	insecure, _ := v.(bool)
	if !insecure {
		return pinTask{}, false
	}
	if pcs, _ := ts["pinnedPeerCertSha256"].(string); pcs != "" {
		return pinTask{}, false // the config already pins
	}
	st, _ := out["settings"].(map[string]any)
	host, _ := st["address"].(string)
	port := toInt(st["port"])
	if host == "" || port == 0 {
		return pinTask{}, false
	}
	sni, _ := ts["serverName"].(string)
	return pinTask{host: host, port: port, serverName: sni}, true
}

func toInt(v any) int {
	switch x := v.(type) {
	case float64:
		return int(x)
	case string:
		n, _ := strconv.Atoi(x)
		return n
	}
	return 0
}

// pinnedConfig returns the config with pinnedPeerCertSha256 filled in where we could fetch the certificate.
func (h *Outbound) pinnedConfig() []byte {
	outs, _ := h.cfgObj["outbounds"].([]any)
	changed := false
	for _, p := range h.pins {
		for i, o := range outs {
			m, _ := o.(map[string]any)
			if m == nil {
				continue
			}
			st, _ := m["settings"].(map[string]any)
			if st == nil || st["address"] != p.host || toInt(st["port"]) != p.port {
				continue
			}
			ss, _ := m["streamSettings"].(map[string]any)
			ts, _ := ss["tlsSettings"].(map[string]any)
			if ts == nil {
				continue
			}
			if pcs, _ := ts["pinnedPeerCertSha256"].(string); pcs != "" {
				continue
			}
			sum, err := h.fetchCertHash(p)
			if err != nil {
				h.logger.Warn("allowInsecure: cannot fetch the certificate of ", p.host, ":", p.port, ": ", err)
				continue
			}
			ts["pinnedPeerCertSha256"] = sum
			h.logger.Info("allowInsecure: pinned the certificate of ", p.host, ":", p.port, " (sha256 ", sum[:16], "…)")
			changed = true
			_ = i
		}
	}
	if !changed {
		return h.config
	}
	raw, err := stdjson.Marshal(h.cfgObj)
	if err != nil {
		return h.config
	}
	h.config, h.pins = raw, nil // pinned once per instance
	return raw
}

func (h *Outbound) fetchCertHash(p pinTask) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := h.dialer.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddrHostPort(p.host, uint16(p.port)))
	if err != nil {
		return "", err
	}
	defer conn.Close()
	name := p.serverName
	if name == "" && net.ParseIP(p.host) == nil {
		name = p.host
	}
	tc := tls.Client(conn, &tls.Config{ServerName: name, InsecureSkipVerify: true, NextProtos: []string{"h2", "http/1.1"}})
	if err := tc.HandshakeContext(ctx); err != nil {
		return "", err
	}
	certs := tc.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return "", fmt.Errorf("no certificate")
	}
	sum := sha256.Sum256(certs[0].Raw)
	return hex.EncodeToString(sum[:]), nil
}
