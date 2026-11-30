#!/bin/sh
set -eu

base=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
mode=local
policy=
public_key=
cluster_packages=false
gateway_packages=false
package_index_ready=false
while [ "$#" -gt 0 ]; do
    case "$1" in
        --mode) mode=${2:?}; shift 2 ;;
        --policy) policy=${2:?}; shift 2 ;;
        --public-key-file) public_key=${2:?}; shift 2 ;;
        --cluster-dependencies|--cluster-create) cluster_packages=true; shift ;;
        --gateway-dependencies) gateway_packages=true; shift ;;
        *) printf '%s\n' "Unknown host installation option" >&2; exit 2 ;;
    esac
done
[ "$(id -u)" -eq 0 ] && [ -d /run/systemd/system ] || {
    printf '%s\n' "Host installation requires root and systemd" >&2
    exit 1
}
(
    . /etc/os-release
    case "$ID:$VERSION_ID:$(uname -m)" in
        debian:12:x86_64|debian:12:aarch64|debian:13:x86_64|debian:13:aarch64|ubuntu:24.04:x86_64|ubuntu:24.04:aarch64) ;;
        *) printf '%s\n' "Unsupported OS or architecture" >&2; exit 1 ;;
    esac
)
case "$mode" in
    local) account=nx-network-admin ;;
    ssh)
        account=nx-network-rpc
        [ -n "$public_key" ] && [ -f "$public_key" ] || {
            printf '%s\n' "SSH mode requires an operator-approved public key file" >&2
            exit 2
        }
        ;;
    *) printf '%s\n' "Mode must be local or ssh" >&2; exit 2 ;;
esac

private_path() {
    [ ! -L "$1" ] || return 1
    if [ -e "$1" ]; then
        metadata=$(stat -c '%u %a' -- "$1") || return 1
        permissions=${metadata#* }
        [ "${metadata%% *}" = 0 ] && [ "$((0$permissions & 077))" -eq 0 ] || return 1
    fi
}

policy_dst=/etc/nx-network-agent/policy.json
for directory in /etc/nx-network-agent /var/lib/nx-network-agent; do
    if ! private_path "$directory" || { [ -e "$directory" ] && [ ! -d "$directory" ]; }; then
        printf '%s\n' "Host agent directory must be root-only" >&2
        exit 1
    fi
done
if ! private_path "$policy_dst" || { [ -e "$policy_dst" ] && [ ! -f "$policy_dst" ]; }; then
    printf '%s\n' "Host policy must be a root-only regular file" >&2
    exit 1
fi
if [ -n "$policy" ]; then
    [ -f "$policy" ] || {
        printf '%s\n' "Host policy file is missing" >&2
        exit 1
    }
    if [ -f "$policy_dst" ] && ! cmp -s "$policy" "$policy_dst"; then
        printf '%s\n' "Host policy already exists. Review and update it explicitly on this host." >&2
        exit 1
    fi
    if ! command -v python3 >/dev/null 2>&1 && [ "$cluster_packages" = true ] && [ ! -e "$policy_dst" ]; then
        export DEBIAN_FRONTEND=noninteractive
        apt-get update </dev/null
        apt-get install -y --no-install-recommends python3 </dev/null
        package_index_ready=true
    fi
    if ! command -v python3 >/dev/null 2>&1 || ! python3 - "$policy" <<'PY'
import json
from pathlib import Path
import sys

try:
    with Path(sys.argv[1]).open("rb") as source:
        policy = source.read(65537)
    if len(policy) > 65536 or not isinstance(json.loads(policy), dict):
        raise ValueError
except (OSError, ValueError):
    raise SystemExit(1)
PY
    then
        printf '%s\n' "Validating the host policy requires Python 3 and a valid JSON object" >&2
        exit 1
    fi
fi

missing=
packages="sudo openssh-client python3 python3-yaml wireguard-tools iproute2 curl ca-certificates openssl"
if [ "$cluster_packages" = true ]; then
    packages="$packages keepalived iputils-arping"
fi
if [ "$gateway_packages" = true ]; then
    packages="$packages nftables"
fi
for package in $packages; do
    if [ "$(dpkg-query -W -f '${db:Status-Status}' "$package" 2>/dev/null || true)" != installed ]; then
        missing="$missing $package"
    fi
done
if [ -n "$missing" ]; then
    export DEBIAN_FRONTEND=noninteractive
    if [ "$package_index_ready" = false ]; then
        apt-get update </dev/null
    fi
    # Each value is a fixed package name from the list above.
    apt-get install -y --no-install-recommends $missing </dev/null
fi

if [ "$mode" = ssh ]; then
    key_line=$(python3 - "$public_key" <<'PY'
import base64
import re
import sys
from pathlib import Path
lines = Path(sys.argv[1]).read_text().splitlines()
if len(lines) != 1 or len(lines[0]) > 4096:
    raise SystemExit("Expected a single OpenSSH public key")
match = re.fullmatch(r"ssh-ed25519 ([A-Za-z0-9+/]+={0,2})(?: [^\r\n]*)?", lines[0])
if not match:
    raise SystemExit("Expected an Ed25519 OpenSSH public key")
raw = base64.b64decode(match[1], validate=True)
if not raw.startswith(b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20") or len(raw) != 51:
    raise SystemExit("Invalid Ed25519 public key")
print("ssh-ed25519 " + match[1])
PY
)
fi

home="/var/lib/$account"
if ! id "$account" >/dev/null 2>&1; then
    if [ "$mode" = ssh ]; then shell=/bin/sh; else shell=/usr/sbin/nologin; fi
    useradd --system --user-group --home-dir "$home" --shell "$shell" "$account"
fi
[ "$(getent passwd "$account" | cut -d: -f6)" = "$home" ] || {
    printf '%s\n' "Service account has an unexpected home" >&2
    exit 1
}
install -d -o "$account" -g "$account" -m 0700 "$home"
install -d -m 0755 /usr/local/lib/nx-network-agent /usr/local/sbin
install -m 0644 "$base/host/wireguard.py" "$base/host/mihomo.py" "$base/host/cluster.py" "$base/host/cluster_wg.py" /usr/local/lib/nx-network-agent/
for module in adopt subscriptions gateway cluster_mihomo cluster_ha bootstrap cluster_update cluster_jobs peer_routes; do
    if [ -f "$base/host/$module.py" ]; then
        install -m 0644 "$base/host/$module.py" /usr/local/lib/nx-network-agent/
    fi
done
install -m 0755 "$base/host/agent.py" /usr/local/sbin/nx-network-agent
install -d -m 0700 /etc/nx-network-agent /var/lib/nx-network-agent

if [ ! -e "$policy_dst" ]; then
    (
        umask 077
        staged=$(mktemp /etc/nx-network-agent/.policy.XXXXXXXX)
        trap 'rm -f "$staged"' EXIT
        trap 'exit 1' HUP INT TERM
        if [ -n "$policy" ]; then
            cat -- "$policy" >"$staged"
        else
            printf '%s\n' '{"writes_enabled":false,"write_scopes":[],"wg":{"interfaces":["wg0"]},"mihomo":{"allow_install":false}}' >"$staged"
        fi
        ln -T -- "$staged" "$policy_dst"
    )
fi

sudo_rule="$account ALL=(root) NOPASSWD: /usr/local/sbin/nx-network-agent \"\""
if [ "$mode" = ssh ]; then
    sudo_rule="Defaults:$account env_keep += \"SSH_ORIGINAL_COMMAND\"
$sudo_rule"
fi
printf '%s\n' "$sudo_rule" | visudo -cf - >/dev/null
printf '%s\n' "$sudo_rule" | install -m 0440 /dev/stdin "/etc/sudoers.d/$account"

if [ "$mode" = ssh ]; then
    install -d -o "$account" -g "$account" -m 0700 "$home/.ssh"
    keys="$home/.ssh/authorized_keys"
    approved="restrict,command=\"/usr/bin/sudo -n /usr/local/sbin/nx-network-agent\" $key_line"
    if [ -f "$keys" ] && [ "$(cat "$keys")" != "$approved" ]; then
        printf '%s\n' "SSH enrollment already exists with a different public key" >&2
        exit 1
    fi
    printf '%s\n' "$approved" | install -o "$account" -g "$account" -m 0600 /dev/stdin "$keys"
fi
printf '%s\n' "Installed the restricted $mode host helper."
