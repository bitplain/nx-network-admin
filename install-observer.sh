#!/bin/sh
set -eu
base=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
[ "$#" -eq 1 ] && [ "$(id -u)" -eq 0 ] && [ -d /run/systemd/system ] || {
    printf '%s\n' 'Usage on a systemd host: sudo ./install-observer.sh /path/to/private-observer.json' >&2
    exit 2
}
if [ -f "$base/SHA256SUMS" ]; then (cd "$base" && sha256sum -c SHA256SUMS); fi
[ -x "$base/nx-network-admin" ] || {
    printf '%s\n' 'Extract the NX Network Admin archive for this host first.' >&2
    exit 1
}
"$base/nx-network-admin" version
exec python3 - "$base" "$1" <<'PY'
import json
import os
from pathlib import Path
import pwd
import stat
import subprocess
import sys
import tempfile

account = "nx-network-observer"
unit = account + ".service"
state = Path("/var/lib") / account
base, source = (Path(argument) for argument in sys.argv[1:])
config_home = Path("/etc") / account
config_path = config_home / "observer.json"
binary_path = Path("/usr/local/sbin") / account
unit_path = Path("/etc/systemd/system") / unit


def run(*args, **kwargs):
    return subprocess.run(args, check=True, stdin=subprocess.DEVNULL, **kwargs)


def private_file(path, limit):
    if not path.is_absolute():
        raise ValueError("Use absolute paths for private files")
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
            raise ValueError("Observer inputs must be root-only regular files")
        value = stream.read(limit + 1)
    if len(value) > limit:
        raise ValueError("Observer input exceeds its size limit")
    return value


def install_file(path, body, mode, gid):
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".observer-", delete=False) as stream:
        temp = Path(stream.name)
        try:
            stream.write(body)
            stream.flush()
            os.fsync(stream.fileno())
            os.fchmod(stream.fileno(), mode)
            os.fchown(stream.fileno(), 0, gid)
            temp.replace(path)
        finally:
            temp.unlink(missing_ok=True)


def archive_existing(path):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise ValueError("Existing observer file has unsafe ownership or permissions")
    return (path.read_bytes(), stat.S_IMODE(info.st_mode), info.st_gid)


def install():
    config = json.loads(private_file(source, 65536))
    if not isinstance(config, dict):
        raise ValueError("Observer config must be a JSON object")
    secrets = {}
    for field, name in (
        ("mihomo_secret_file", "mihomo.secret"), ("telegram_token_file", "telegram.token"),
    ):
        path = config.get(field)
        if path is not None and path != "":
            destination = config_home / name
            secrets[destination] = private_file(Path(path), 4096)
            config[field] = str(destination)
    config["state_dir"] = str(state)
    aid = subprocess.run(("systemctl", "is-active", "--quiet", unit), check=False).returncode == 0
    enabled = subprocess.run(("systemctl", "is-enabled", "--quiet", unit), check=False).returncode == 0
    try:
        service = pwd.getpwnam(account)
    except KeyError:
        run("useradd", "--system", "--user-group", "--home-dir", str(state), "--shell", "/usr/sbin/nologin", account)
        service = pwd.getpwnam(account)
    if Path(service.pw_dir) != state or service.pw_uid == 0:
        raise ValueError("Observer service account has an unexpected home")
    if config_home.is_symlink() or (config_home.exists() and not config_home.is_dir()):
        raise ValueError("Observer configuration directory is invalid")
    config_home.mkdir(mode=0o750, exist_ok=True)
    if config_home.stat().st_uid != 0 or config_home.stat().st_mode & 0o022:
        raise ValueError("Observer configuration directory is not root-controlled")
    os.chown(config_home, 0, service.pw_gid)
    os.chmod(config_home, 0o750)
    files = {path: (body, 0o640, service.pw_gid) for path, body in secrets.items()}
    files[config_path] = (json.dumps(config, ensure_ascii=False, indent=2).encode() + b"\n", 0o640, service.pw_gid)
    files[binary_path] = ((base / "nx-network-admin").read_bytes(), 0o755, 0)
    files[unit_path] = ((base / unit).read_bytes(), 0o644, 0)
    backups = {path: archive_existing(path) for path in files}
    started = False
    try:
        for path, entry in files.items():
            install_file(path, *entry)
        run("runuser", "-u", account, "--", str(binary_path), "observe", "--check")
        run("systemctl", "daemon-reload")
        started = True
        run("systemctl", "restart", unit)
        run("systemctl", "is-active", "--quiet", unit)
        if not enabled:
            run("systemctl", "enable", unit)
    except BaseException:
        if started:
            subprocess.run(("systemctl", "stop", unit), check=False)
            if not enabled:
                subprocess.run(("systemctl", "disable", unit), check=False)
        for path, entry in backups.items():
            if entry is None:
                path.unlink(missing_ok=True)
            else:
                install_file(path, *entry)
        run("systemctl", "daemon-reload")
        if aid:
            run("systemctl", "restart", unit)
        raise
    print("Installed the local observer for " + account + ".")


try:
    install()
except (OSError, ValueError, TypeError, subprocess.SubprocessError):
    sys.exit("Could not install the observer. Verify its private configuration and service journal.")
PY
