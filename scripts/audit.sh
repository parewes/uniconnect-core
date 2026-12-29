#!/usr/bin/env bash
# What the three profiles are made of. Fails if a VPN engine of somebody else is in one of them.
#   scripts/audit.sh          check
#   scripts/audit.sh report   and print a table for docs/DEPENDENCIES.md
set -euo pipefail
cd "$(dirname "$0")/.."

# whole engines and the libraries that only they are made of. gVisor (sagernet/gvisor) is a TCP/IP stack, wireguard-go and
# amneziawg-go are the protocols themselves: they are not here.
engines='^github\.com/(sagernet/(sing|cronet|tailscale|quic-go|smux|wireguard-go|ws)|xtls/|XTLS/|metacubex/(mihomo|sing|quic-go|tls|utls|http|mipstack|tailscale)|v2fly/|v2ray/)|^github\.com/shadowsocks/go-shadowsocks2'

bad=0
if grep -E "$(echo "$engines" | sed 's/\^/ /g; s/ github/(^|[[:space:]])github/')" go.mod go.sum; then
	echo "a foreign engine is in go.mod or go.sum" >&2
	bad=1
fi
for target in windows/amd64 windows/arm64 linux/amd64 linux/arm64; do
	for profile in lite adaptive full; do
		tags=$profile
		[ "$profile" = adaptive ] && tags=
		list=$(GOOS=${target%/*} GOARCH=${target#*/} CGO_ENABLED=0 go list -deps -tags "$tags" ./cmd/uniconnect-core)
		if echo "$list" | grep -E "$engines"; then
			echo "$target $profile: a foreign engine is inside" >&2
			bad=1
		fi
		modules=$(GOOS=${target%/*} GOARCH=${target#*/} CGO_ENABLED=0 go list -deps -tags "$tags" -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}}{{end}}{{end}}' ./cmd/uniconnect-core | sort -u | grep . || true)
		echo "$target $profile: $(echo "$list" | wc -l) packages, $(echo "$modules" | wc -l) modules of others"
		if [ "${1:-}" = report ] && [ "$target" = windows/amd64 ]; then
			echo "$modules" | sed "s/^/$profile /"
		fi
	done
done
exit $bad
