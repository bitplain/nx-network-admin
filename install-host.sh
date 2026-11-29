#!/bin/sh
set -eu

base=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
mode=local
policy=
public_key=
while [ "$#" -gt 0 ]; do
    case "$1" in
        --mode) mode=${2:?}; shift 2 ;;
        --policy) policy=${2:?}; shift 2 ;;
        --public-key-file) public_key=${2:?}; shift 2 ;;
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

missing=
for package in sudo openssh-client python3 python3-yaml wireguard-tools iproute2 curl ca-certificates openssl; do
    if [ "$(dpkg-query -W -f '${db:Status-Status}' "$package" 2>/dev/null || true)" != installed ]; then
        missing="$missing $package"
    fi
done
if [ -n "$missing" ]; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update </dev/null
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
install -m 0644 "$base/host/wireguard.py" "$base/host/mihomo.py" /usr/local/lib/nx-network-agent/
if [ -f "$base/host/subscriptions.py" ]; then
    install -m 0644 "$base/host/subscriptions.py" /usr/local/lib/nx-network-agent/
fi
install -m 0755 "$base/host/agent.py" /usr/local/sbin/nx-network-agent
install -d -m 0700 /etc/nx-network-agent /var/lib/nx-network-agent

policy_dst=/etc/nx-network-agent/policy.json
if [ -n "$policy" ]; then
    python3 -m json.tool "$policy" >/dev/null
    if [ -f "$policy_dst" ] && ! cmp -s "$policy" "$policy_dst"; then
        printf '%s\n' "Host policy already exists. Review and update it explicitly on this host." >&2
        exit 1
    fi
    install -m 0600 "$policy" "$policy_dst"
elif [ ! -e "$policy_dst" ]; then
    umask 077
    if [ "$mode" = local ]; then
        printf '%s\n' '{"writes_enabled":true,"wg":{"interfaces":[]},"mihomo":{"allow_install":true}}' >"$policy_dst"
    else
        printf '%s\n' '{"writes_enabled":false,"wg":{"interfaces":["wg0"]},"mihomo":{}}' >"$policy_dst"
    fi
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
