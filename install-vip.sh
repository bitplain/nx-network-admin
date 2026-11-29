#!/bin/sh
set -eu
base=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
umask 077
exec python3 - "$base" "$@" <<'PY'
import argparse
import fcntl
import grp
import json
import os
from pathlib import Path
import pwd
import re
import stat
import subprocess
import sys
import tempfile
import time


USER = "nx-network-vip"
DIRECTORY = Path("/etc/nx-network-vip")
UNIT = "nx-network-admin-vip.service"
UNIT_PATH = Path("/etc/systemd/system") / UNIT
BINARY = "/usr/local/sbin/nx-network-admin"
LIMIT = 128 * 1024


class InstallError(Exception):
    pass


def run(*args):
    subprocess.run(args, check=True, stdin=subprocess.DEVNULL, timeout=30)


def running_status(action):
    return subprocess.run(["systemctl", action, "--quiet", UNIT], stdin=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL, timeout=10).returncode == 0


def read_file(path, *, key=False):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        mask = 0o027 if key else 0o022
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & mask:
            raise InstallError("Use a root-owned regular input file with restricted permissions")
        data = stream.read(LIMIT + 1)
    if not data or len(data) > LIMIT:
        raise InstallError("A VIP installation file is empty or too large")
    return data, stat.S_IMODE(info.st_mode), info.st_gid


def write_file(path, data, mode, group):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        stage = Path(stream.name)
        try:
            stream.write(data)
            stream.flush()
            os.fchown(stream.fileno(), 0, group)
            os.fchmod(stream.fileno(), mode)
            os.fsync(stream.fileno())
            stage.replace(path)
        finally:
            stage.unlink(missing_ok=True)


def check_directory():
    DIRECTORY.mkdir(mode=0o750, exist_ok=True)
    mode = DIRECTORY.lstat()
    if not stat.S_ISDIR(mode.st_mode) or mode.st_uid != 0 or mode.st_mode & 0o022:
        raise InstallError("The VIP config directory must be owned by root")


def account_group():
    try:
        pwd.getpwnam(USER)
    except KeyError:
        run("useradd", "--system", "--user-group", "--no-create-home", "--home-dir", "/nonexistent",
            "--shell", "/usr/sbin/nologin", USER)
    account = pwd.getpwnam(USER)
    group = grp.getgrnam(USER)
    if account.pw_uid == 0 or account.pw_gid != group.gr_gid or account.pw_dir != "/nonexistent":
        raise InstallError("The VIP service account has unexpected privileges or a home directory")
    return group.gr_gid


def configuration(args, directory):
    config = {
        "listen": args.listen,
        "tls_cert": str(directory / "vip.crt"),
        "tls_key": str(directory / "vip.key"),
        "backends": [
            {"address": args.local, "tls_cert": str(directory / "local.crt")},
            {"address": args.peer, "tls_cert": str(directory / "peer.crt")},
        ],
        "allowed_clients": args.allow_client,
    }
    if args.allow_writes:
        config["allow_writes"] = True
    return json.dumps(config, indent=2).encode() + b"\n"


def wait_for_listener(address):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        pid = subprocess.check_output(["systemctl", "show", "--property=MainPID", "--value", UNIT],
                                      text=True, timeout=5).strip()
        if pid.isdecimal() and pid != "0":
            sockets = subprocess.check_output(["ss", "-Hlnpt"], text=True, timeout=5)
            for record in sockets.splitlines():
                fields = record.split()
                if len(fields) >= 5 and fields[3] == address and re.search(r"\bpid=" + pid + r"[,) ]", record):
                    return
        time.sleep(0.25)
    raise InstallError("The VIP service did not open the configured TCP listener")


def install(args, source):
    source_unit = read_file(source / UNIT)[0]
    content = {
        "vip.crt": read_file(args.tls_cert)[0],
        "vip.key": read_file(args.tls_key, key=True)[0],
        "local.crt": read_file(args.local_cert)[0],
        "peer.crt": read_file(args.peer_cert)[0],
    }
    with tempfile.TemporaryDirectory(prefix="nx-network-vip-") as private:
        directory = Path(private)
        for name, data in content.items():
            write_file(directory / name, data, 0o600, 0)
        config = directory / "gateway.json"
        write_file(config, configuration(args, directory), 0o600, 0)
        run(BINARY, "vip-gateway", "--check", "--config", str(config))

    check_directory()
    group = account_group()
    os.chown(DIRECTORY, 0, group)
    DIRECTORY.chmod(0o750)
    desired = {DIRECTORY / name: (data, 0o640, group) for name, data in content.items()}
    desired[DIRECTORY / "gateway.json"] = (configuration(args, DIRECTORY), 0o640, group)
    desired[UNIT_PATH] = (source_unit, 0o644, 0)
    previous = {}
    for path in desired:
        try:
            previous[path] = read_file(path, key=path.name == "vip.key")
        except FileNotFoundError:
            pass
    if UNIT_PATH in previous and b"ExecStart=/usr/local/sbin/nx-network-admin vip-gateway " not in previous[UNIT_PATH][0]:
        raise InstallError("A different systemd service already owns the VIP unit path")
    active = running_status("is-active")
    enabled = running_status("is-enabled")
    try:
        for path, values in desired.items():
            write_file(path, *values)
        run("systemctl", "daemon-reload")
        run("systemctl", "enable", UNIT)
        run("systemctl", "restart", UNIT)
        wait_for_listener(args.listen)
    except (OSError, InstallError, subprocess.SubprocessError):
        try:
            if active or UNIT_PATH.exists():
                run("systemctl", "stop", UNIT)
                if not enabled:
                    run("systemctl", "disable", UNIT)
        finally:
            for path in desired:
                if path in previous:
                    write_file(path, *previous[path])
                else:
                    path.unlink(missing_ok=True)
            run("systemctl", "daemon-reload")
            if active:
                run("systemctl", "start", UNIT)
        raise
    print("VIP gateway listening on https://" + args.listen + "/")


def main():
    parser = argparse.ArgumentParser(prog="install-vip.sh", allow_abbrev=False)
    for flag in ("listen", "local", "peer"):
        parser.add_argument("--" + flag, required=True, metavar="IP:PORT")
    for flag in ("local-cert", "peer-cert", "tls-cert", "tls-key"):
        parser.add_argument("--" + flag, required=True, type=Path)
    parser.add_argument("--allow-client", action="append", required=True, metavar="CIDR")
    parser.add_argument("--allow-writes", action="store_true")
    args = parser.parse_args(sys.argv[2:])
    if os.geteuid() != 0 or not Path("/run/systemd/system").is_dir():
        raise InstallError("VIP installation requires root and systemd")
    lock = os.open("/run/lock/nx-network-admin-install.lock",
                   os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(lock, "wb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
            raise InstallError("The installer lock has unexpected ownership or permissions")
        fcntl.flock(stream, fcntl.LOCK_EX)
        install(args, Path(sys.argv[1]))


try:
    main()
except InstallError as error:
    print(f"install-vip: {error}", file=sys.stderr)
    sys.exit(1)
except (OSError, KeyError, subprocess.SubprocessError):
    print("install-vip: installation failed. Check the package, input files and systemd journal.", file=sys.stderr)
    sys.exit(1)
PY
