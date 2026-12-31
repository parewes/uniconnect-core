#!/usr/bin/env bash
# Builds the three profiles of UniConnect Core. The same commit gives the same bytes on every machine.
#   scripts/build.sh [OUTPUT] [TARGET…]     targets: windows/amd64 linux/arm64 …
# The names say what is inside: uniconnect-core-lite-2.1.0-windows-x64.exe
#   PROFILES="lite full"     only these profiles
#   GOTOOLCHAIN              another Go; the bytes are the same only with the same one
set -euo pipefail
cd "$(dirname "$0")/.."
version=$(cat VERSION)
out=${1:-dist}
shift || true
targets=${*:-windows/amd64 windows/arm64 linux/amd64 linux/arm64 darwin/amd64 darwin/arm64}
mkdir -p "$out"
out=$(cd "$out" && pwd)
export CGO_ENABLED=0 GOTOOLCHAIN=${GOTOOLCHAIN:-go1.27.5} GOARM=7 GOMIPS=softfloat
flags="-s -w -buildid= -X github.com/parewes/uniconnect-core/v2/native.CoreVersion=$version"
for target in $targets; do
	os=${target%/*} arch=${target#*/}
	name=$arch ext=
	[ "$arch" = amd64 ] && name=x64
	[ "$arch" = arm ] && name=armv7
	[ "$os" = windows ] && ext=.exe
	for profile in ${PROFILES:-lite adaptive full}; do
		tags=$profile
		[ "$profile" = adaptive ] && tags=
		file=$out/uniconnect-core-$profile-$version-$os-$name$ext
		GOOS=$os GOARCH=$arch go build -trimpath -buildvcs=false -tags "$tags" -ldflags "$flags" -o "$file" ./cmd/uniconnect-core
		echo "$(basename "$file"): $(($(wc -c < "$file") / 1024)) KiB"
	done
done
cd "$out"
# shellcheck disable=SC2035
sha256sum uniconnect-core-* > SHA256SUMS
