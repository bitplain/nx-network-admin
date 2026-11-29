#!/bin/sh
set -eu
base=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
cd "$base"
output=${RELEASE_OUTPUT_DIR:-dist}
signing_key=${RELEASE_SIGNING_KEY:-}
core_dir=${MIHOMO_HA_DIR:-}
if [ -n "$signing_key" ]; then
    signing_key=$(CDPATH='' cd -- "$(dirname -- "$signing_key")" && pwd)/$(basename -- "$signing_key")
fi
if [ -n "$core_dir" ]; then
    core_dir=$(CDPATH='' cd -- "$core_dir" && pwd)
    if [ -z "$signing_key" ]; then
        printf '%s\n' "The bundled Mihomo build requires a signing key." >&2
        exit 1
    fi
fi
mkdir -p "$output"
stage=$(mktemp -d "$output/build.XXXXXXXX")
trap 'rm -rf "$stage"' EXIT
trap 'exit 1' HUP INT TERM
if command -v sha256sum >/dev/null 2>&1; then
    checksum() { sha256sum "$@"; }
else
    checksum() { shasum -a 256 "$@"; }
fi

case "$(tar --version)" in
    *bsdtar*) set -- --uid 0 --gid 0 --uname root --gname root ;;
    *) set -- --owner=0 --group=0 ;;
esac

release="$stage/release"
mkdir "$release"
cp install.sh nx-addon.json "$release/"
if [ -n "$core_dir" ] && [ -f "$core_dir/mihomo-ha-source.tar.gz" ]; then
    cp "$core_dir/mihomo-ha-source.tar.gz" "$release/"
fi
for arch in amd64 arm64; do
    name="nx-network-admin-linux-$arch"
    package="$stage/$name"
    mkdir -p "$package/host"
    CGO_ENABLED=0 GOOS=linux GOARCH="$arch" "${GO:-go}" build -trimpath -buildvcs=false -o "$package/nx-network-admin" .
    cp nx-addon.json nx-network-admin.service nx-network-observer.service observer.example.json \
        nx-network-admin-vip.service install.sh install-host.sh install-observer.sh install-vip.sh \
        README.md LICENSE THIRD_PARTY_NOTICES.txt "$package/"
    cp host/*.py "$package/host/"
    if [ -n "$core_dir" ]; then
        install -m 0755 "$core_dir/mihomo-linux-$arch" "$package/mihomo-ha"
        cp nx-network-fakeip.service "$package/"
    fi
    (
        cd "$package"
        checksum nx-network-admin nx-addon.json nx-network-admin.service nx-network-observer.service observer.example.json \
            nx-network-admin-vip.service install.sh install-host.sh install-observer.sh install-vip.sh \
            README.md LICENSE THIRD_PARTY_NOTICES.txt host/*.py >SHA256SUMS
        if [ -f mihomo-ha ]; then
            checksum mihomo-ha nx-network-fakeip.service >>SHA256SUMS
        fi
    )
    if [ -n "$signing_key" ]; then
        "${GO:-go}" run github.com/nx-panel/addon-kit/cmd/nx-addon sign-sums -key "$signing_key" \
            "$package/SHA256SUMS" >"$package/SHA256SUMS.sig"
    fi
    COPYFILE_DISABLE=1 tar --format=ustar "$@" -czf "$release/$name.tar.gz" -C "$stage" "$name"
done
(
    cd "$release"
    checksum install.sh nx-addon.json nx-network-admin-linux-amd64.tar.gz nx-network-admin-linux-arm64.tar.gz >SHA256SUMS
    if [ -f mihomo-ha-source.tar.gz ]; then
        checksum mihomo-ha-source.tar.gz >>SHA256SUMS
    fi
)
if [ -n "$signing_key" ]; then
    "${GO:-go}" run github.com/nx-panel/addon-kit/cmd/nx-addon sign-sums -key "$signing_key" \
        "$release/SHA256SUMS" >"$release/SHA256SUMS.sig"
fi
# The previous detached signature covers the previous bytes only.
rm -f "$output/SHA256SUMS.sig"
mv "$release"/* "$output/"
