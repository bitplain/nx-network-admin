#!/bin/sh
set -eu
if [ "$#" -ne 2 ]; then
    printf '%s\n' "Usage: $0 arm64|amd64 ABSOLUTE_OUTPUT" >&2
    exit 1
fi
case "$1" in
    arm64) export GOARCH=arm64 GOARM64=v8.0 ;;
    amd64) export GOARCH=amd64 GOAMD64=v1 ;;
    *) printf '%s\n' 'Choose arm64 or amd64' >&2; exit 1 ;;
esac
case "$2" in
    /*) output=$2 ;;
    *) printf '%s\n' 'Supply an absolute output path' >&2; exit 1 ;;
esac
base=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
cd "$base"
test -f vendor/modules.txt
go_bin=${GO:-go}
export GOOS=linux CGO_ENABLED=0 GOTOOLCHAIN=local GOENV=off
export GOFLAGS= GOEXPERIMENT=
version=$("$go_bin" env GOVERSION)
if [ "$version" != go1.27.4 ]; then
    printf '%s\n' 'Reproducing the release requires Go 1.27.4' >&2
    exit 1
fi
ldflags='-X github.com/metacubex/mihomo/constant.Version=v1.19.34 -X github.com/metacubex/mihomo/constant.BuildTime=2026-11-11T13:53:39+08:00 -w -s -buildid='
exec "$go_bin" build -mod=vendor -tags with_gvisor -trimpath -buildvcs=false -ldflags "$ldflags" -o "$output" .
