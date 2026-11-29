#!/bin/sh
set +x
set -eu

base=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
if ! command -v python3 >/dev/null 2>&1; then
    if [ "$(id -u)" -ne 0 ] || [ ! -d /run/systemd/system ] || ! command -v apt-get >/dev/null 2>&1; then
        printf '%s\n' "Installation requires Python 3 on Debian or Ubuntu with systemd" >&2
        exit 1
    fi
    (
        . /etc/os-release
        case "$ID:$VERSION_ID" in
            debian:12|debian:13|ubuntu:24.04) ;;
            *) printf '%s\n' "Use Debian 12/13 or Ubuntu 24.04" >&2; exit 1 ;;
        esac
        umask 022
        export DEBIAN_FRONTEND=noninteractive
        apt-get update </dev/null
        apt-get install -y --no-install-recommends python3 </dev/null
    )
fi

# The NX command can carry secrets. Transfer its arguments on a private,
# unlinked descriptor instead of passing them to a new process on its argv.
umask 077
options_file=$(mktemp)
trap 'rm -f "$options_file"' EXIT
trap 'exit 1' HUP INT TERM
if [ "$#" -gt 0 ]; then
    printf '%s\0' "$@" >"$options_file"
fi
exec 3<"$options_file"
rm -f "$options_file"
trap - EXIT HUP INT TERM
exec python3 - "$base" 4<&0 <<'PY'
import argparse
import base64
import fcntl
import getpass
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import platform
import pwd
import re
import shlex
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
from urllib.parse import urlsplit


REPOSITORY = "bitplain/nx-network-admin"
RELEASE_PUBLIC_KEY = "2S0WuOACzVsUWKmFKZZ3TMmTNxFFMyFcxnXpI0kw7Z4="
TAG = re.compile(r"v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z]+(?:[.-][0-9A-Za-z]+)*)?")
DIGEST = re.compile(r"[0-9A-Fa-f]{64}")
ACCOUNT = "nx-network-admin"
UNIT = ACCOUNT + ".service"
UNIT_PATH = Path("/etc/systemd/system") / UNIT
BINARY_PATH = Path("/usr/local/sbin") / ACCOUNT
CONFIG_DIR = Path("/etc") / ACCOUNT
STATE_DIR = Path("/var/lib") / ACCOUNT
CONFIG = CONFIG_DIR / "controller.json"
ENVIRONMENT = CONFIG_DIR / "nx.env"
CERTIFICATE = CONFIG_DIR / "tls.crt"
KEY = CONFIG_DIR / "tls.key"
LOCAL_SUDO = Path("/etc/sudoers.d") / ACCOUNT
LOCAL_SUDO_CONTENTS = b'nx-network-admin ALL=(root) NOPASSWD: /usr/local/sbin/nx-network-agent ""\n'
LIMITS = {
    ACCOUNT: 50 * 1024 * 1024,
    "install.sh": 128 * 1024,
    "install-host.sh": 128 * 1024,
    UNIT: 16 * 1024,
    "nx-addon.json": 64 * 1024,
    "README.md": 128 * 1024,
    "LICENSE": 64 * 1024,
    "host/agent.py": 128 * 1024,
    "host/mihomo.py": 256 * 1024,
    "host/wireguard.py": 256 * 1024,
    "SHA256SUMS": 16 * 1024,
}
OPTIONAL_LIMITS = {"host/subscriptions.py": 256 * 1024, "THIRD_PARTY_NOTICES.txt": 256 * 1024}
PRIVATE_NETWORKS = tuple(ipaddress.ip_network(value) for value in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7",
))


class InstallError(Exception):
    pass


class InstallArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        raise InstallError("Invalid installation arguments. Run install.sh --help.")


def parse_arguments():
    with os.fdopen(3, "rb") as options:
        argv = [os.fsdecode(value) for value in options.read().split(b"\0")[:-1]]
    parser = InstallArgumentParser(prog="install.sh", allow_abbrev=False)
    parser.add_argument("--method", choices=("script",), default="script")
    parser.add_argument("--version", metavar="TAG", help="release tag, such as v0.1.1")
    parser.add_argument("--binary-file", metavar="ARCHIVE", help="install a local release archive")
    parser.add_argument("--sha256", metavar="DIGEST", help="trusted SHA-256 of the release archive")
    parser.add_argument("--opt", action="append", default=[], metavar="KEY=VALUE", help="NX wizard option")
    parser.add_argument("--panel-url")
    parser.add_argument("--claim-code")
    parser.add_argument("--listen", metavar="IP:PORT")
    parser.add_argument("--tls-name", metavar="NAME")
    parser.add_argument("--certificate", type=Path)
    parser.add_argument("--key", type=Path)
    parser.add_argument("--controller-only", action="store_true")
    parser.add_argument("--skip-mihomo", action="store_true")
    parser.add_argument("--uninstall", action="store_true")
    parser.add_argument("--purge", action="store_true", help="also delete the controller's configuration and state")
    args = parser.parse_args(argv)
    if args.purge and not args.uninstall:
        raise InstallError("--purge requires --uninstall")
    if args.version is not None and not TAG.fullmatch(args.version):
        raise InstallError("Use a release tag such as v0.1.1")
    if args.sha256 is not None and not DIGEST.fullmatch(args.sha256):
        raise InstallError("Expected a 64-character SHA-256 digest")
    if args.binary_file and not args.sha256:
        raise InstallError("--binary-file requires --sha256")
    if bool(args.certificate) != bool(args.key):
        raise InstallError("Provide both --certificate and --key")
    valid_options = {"https", "port", "public_url", "listen_address", "admin_password"}
    answers = {}
    for option in args.opt:
        name, sep, value = option.partition("=")
        if not sep or name not in valid_options or any(char in value for char in "\r\n\0"):
            raise InstallError("Unknown or invalid NX installation option")
        answers[name] = value
    if answers.get("https", "self-signed") != "self-signed":
        raise InstallError("The NX wizard supports self-signed HTTPS for this addon")
    args.opt = answers
    if args.panel_url:
        parse_origin(args.panel_url, ("http", "https"))
    if args.claim_code and not re.fullmatch(r"[A-Za-z0-9_-]{1,256}", args.claim_code):
        raise InstallError("Invalid NX claim code")
    return args


def run(*command, **kwargs):
    return subprocess.run(command, check=True, **kwargs)


def dependencies(*commands):
    missing = {"curl": "curl", "openssl": "openssl"}
    packages = [missing[name] for name in commands if shutil.which(name) is None]
    if packages:
        env = dict(os.environ, DEBIAN_FRONTEND="noninteractive")
        run("apt-get", "update", stdin=subprocess.DEVNULL, env=env, umask=0o022)
        run("apt-get", "install", "-y", "--no-install-recommends", *packages,
            stdin=subprocess.DEVNULL, env=env, umask=0o022)


def download(url, destination, limit):
    run("curl", "--disable", "--fail", "--silent", "--show-error", "--location",
        "--proto", "=https", "--proto-redir", "=https", "--max-redirs", "5",
        "--connect-timeout", "10", "--max-time", "180", "--max-filesize", str(limit),
        "--output", destination, url, stdin=subprocess.DEVNULL)
    if destination.stat().st_size > limit:
        raise InstallError("Release file exceeds its size limit")


def file_digest(path):
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def checksum_entries(raw):
    checksums = {}
    for line in raw.decode("ascii").splitlines():
        match = re.fullmatch(r"([0-9A-Fa-f]{64}) [ *]([A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)?)", line)
        if not match or match[2] in checksums:
            raise InstallError("Invalid SHA256SUMS")
        checksums[match[2]] = match[1].lower()
    return checksums


def signed_checksum(stage, archive_name):
    sums = (stage / "SHA256SUMS").read_bytes()
    try:
        signature = base64.b64decode((stage / "SHA256SUMS.sig").read_bytes().strip(), validate=True)
    except ValueError as exc:
        raise InstallError("Invalid release checksum signature") from exc
    if len(signature) != 64:
        raise InstallError("Invalid release checksum signature")
    public = stage / "developer-public-key.der"
    # RFC 8410 SubjectPublicKeyInfo prefix for an Ed25519 public key.
    public.write_bytes(bytes.fromhex("302a300506032b6570032100") + base64.b64decode(RELEASE_PUBLIC_KEY))
    data = stage / "signed-checksums"
    data.write_bytes(b"nx-addon SHA256SUMS v1\n" + sums)
    signature_file = stage / "release-signature"
    signature_file.write_bytes(signature)
    result = subprocess.run(
        ["openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER",
         "-inkey", public, "-in", data, "-sigfile", signature_file],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    if result.returncode != 0:
        raise InstallError("Release checksum signature did not match the pinned developer key")
    expected = checksum_entries(sums).get(archive_name)
    if expected is None:
        raise InstallError("SHA256SUMS is missing the package checksum")
    return expected


def unpack_release(archive, destination, package_name):
    remaining = LIMITS | OPTIONAL_LIMITS
    with tarfile.open(archive, "r|gz") as source:
        for member in source:
            if member.isdir() and member.name in {package_name, package_name + "/host"}:
                continue
            prefix = package_name + "/"
            if not member.name.startswith(prefix):
                raise InstallError("Unexpected member in release archive")
            name = member.name.removeprefix(prefix)
            limit = remaining.pop(name, 0)
            if not member.isfile() or not 0 < member.size <= limit:
                raise InstallError("Unexpected member in release archive")
            path = destination / name
            path.parent.mkdir(parents=True, exist_ok=True)
            with source.extractfile(member) as data, path.open("xb") as output:
                shutil.copyfileobj(data, output)
    if LIMITS.keys() & remaining.keys():
        raise InstallError("Incomplete release archive")
    for name in (ACCOUNT, "install-host.sh"):
        (destination / name).chmod(0o755)


def stage_release(args, base, stage, arch):
    package_name = f"{ACCOUNT}-linux-{arch}"
    archive_name = package_name + ".tar.gz"
    if not args.binary_file and not args.sha256 and (base / ACCOUNT).is_file():
        if args.version and not (base / "nx-addon.json").is_file():
            raise InstallError("The extracted package is missing its manifest")
        return base

    archive = stage / archive_name
    expected = args.sha256
    if args.binary_file:
        shutil.copyfile(args.binary_file, archive)
    else:
        dependencies("curl")
        if not args.version:
            if expected:
                raise InstallError("Use --version with a trusted checksum for a GitHub download")
            latest = stage / "latest.json"
            download(f"https://api.github.com/repos/{REPOSITORY}/releases/latest", latest, 1024 * 1024)
            release = json.loads(latest.read_bytes())
            tag = release.get("tag_name") if isinstance(release, dict) else None
            if not isinstance(tag, str) or not TAG.fullmatch(tag):
                raise InstallError("Invalid tag for the latest GitHub release")
            args.version = tag
        url = f"https://github.com/{REPOSITORY}/releases/download/{args.version}"
        if not expected:
            dependencies("openssl")
            download(url + "/SHA256SUMS", stage / "SHA256SUMS", 64 * 1024)
            download(url + "/SHA256SUMS.sig", stage / "SHA256SUMS.sig", 1024)
            expected = signed_checksum(stage, archive_name)
        download(f"{url}/{archive_name}", archive, 50 * 1024 * 1024)
    if not hmac.compare_digest(file_digest(archive), expected.lower()):
        raise InstallError("Release archive checksum did not match")
    package = stage / package_name
    unpack_release(archive, package, package_name)
    return package


def verify_package(package, version):
    sums = package / "SHA256SUMS"
    if sums.exists():
        checksums = checksum_entries(sums.read_bytes())
        expected_files = LIMITS.keys() - {"SHA256SUMS"}
        expected_files |= {name for name in OPTIONAL_LIMITS if (package / name).exists()}
        if checksums.keys() != expected_files:
            raise InstallError("The package checksums do not cover the expected files")
        for name, digest in checksums.items():
            path = package / name
            if not stat.S_ISREG(path.lstat().st_mode) or not hmac.compare_digest(file_digest(path), digest):
                raise InstallError("Extracted package checksum did not match")
    binary = package / ACCOUNT
    installed = run(binary, "version", capture_output=True, text=True).stdout.strip()
    if version and installed != version.removeprefix("v"):
        raise InstallError("Release archive version did not match the requested tag")
    print(f"NX Network Admin {installed}", flush=True)
    return binary


def parse_origin(value, schemes):
    try:
        if any(char.isspace() or ord(char) < 32 for char in value) or "\\" in value:
            raise ValueError
        url = urlsplit(value)
        if (url.scheme not in schemes or not url.hostname or url.username is not None
                or url.password is not None or url.path not in ("", "/") or url.query or url.fragment
                or url.port == 0):
            raise ValueError
        return url
    except ValueError as exc:
        raise InstallError("Use an origin with no credentials, query, or path") from exc


def dns_or_ip(host):
    try:
        return "IP:" + str(ipaddress.ip_address(host))
    except ValueError:
        if len(host) > 253 or not all(
            re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", part)
            for part in host.split(".")
        ):
            raise InstallError("Invalid TLS host name")
        return "DNS:" + host


def binding(args):
    public = parse_origin(args.opt["public_url"], ("https",)) if args.opt.get("public_url") else None
    host, port = "127.0.0.1", "9443"
    if args.listen:
        host, sep, port = args.listen.rpartition(":")
        if not sep:
            raise InstallError("Use --listen with an explicit private IP address and port")
        host = host.strip("[]")
    if public and not args.listen and not args.opt.get("listen_address"):
        host = public.hostname
    host = args.opt.get("listen_address") or host
    port = args.opt.get("port") or (str(public.port or 443) if public and not args.listen else port)
    try:
        address = ipaddress.ip_address(host)
        private = address.is_loopback or any(address in network for network in PRIVATE_NETWORKS)
        if (not private or getattr(address, "scope_id", None) or not re.fullmatch(r"[0-9]{1,5}", port)
                or not 1024 <= int(port) <= 65535):
            raise ValueError
    except ValueError as exc:
        raise InstallError("Use an explicit private listen IP and a port from 1024 to 65535") from exc
    if public and (public.port or 443) != int(port):
        raise InstallError("The HTTPS origin and the addon port must match")
    name = args.tls_name or (public.hostname if public else str(address))
    if public and name.lower() != public.hostname:
        raise InstallError("The HTTPS origin and the TLS host name must match")
    listen_host = f"[{address}]" if address.version == 6 else str(address)
    return f"{listen_host}:{int(port)}", name, dns_or_ip(name)


def read_private(path):
    mode = path.lstat()
    if not stat.S_ISREG(mode.st_mode) or mode.st_uid != 0 or mode.st_mode & 0o022:
        raise InstallError("Controller installation path has unexpected ownership or permissions")
    return path.read_bytes()


def write_file(path, content, mode, group=0):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as handle:
        staged = Path(handle.name)
        try:
            handle.write(content)
            handle.flush()
            os.fchown(handle.fileno(), 0, group)
            os.fchmod(handle.fileno(), mode)
            staged.replace(path)
        finally:
            staged.unlink(missing_ok=True)


def environment(args):
    raw = ""
    if ENVIRONMENT.exists() or ENVIRONMENT.is_symlink():
        raw = read_private(ENVIRONMENT).decode()
        if ENVIRONMENT.stat().st_mode & 0o077:
            raise InstallError("The NX environment file must be root-only")
    values = {}
    if args.panel_url:
        values["NX_PANEL_URL"] = args.panel_url
    if args.claim_code:
        values["NX_CLAIM_CODE"] = args.claim_code
    output = []
    previous_claim = None
    for line in raw.splitlines(keepends=True):
        key, sep, value = line.partition("=")
        key = key.strip()
        if sep and key == "NX_CLAIM_CODE":
            previous_claim = value.strip().strip('"').strip("'")
        if not sep or key not in values:
            output.append(line)
    if output and not output[-1].endswith("\n"):
        output.append("\n")
    for key, value in values.items():
        # systemd's EnvironmentFile accepts a quoted literal on one line.
        quoted = value.replace("\\", "\\\\").replace('"', '\\"')
        output.append(f'{key}="{quoted}"\n')
    return "".join(output).encode(), bool(args.claim_code and args.claim_code != previous_claim)


def password_hash(binary, answer):
    with os.fdopen(4, "rb") as input_stream:
        if answer is None:
            if os.isatty(input_stream.fileno()):
                answer = getpass.getpass("Administrator password (10–72 bytes): ")
            else:
                raw = input_stream.readline(257)
                return run(binary, "hash-password", input=raw, stdout=subprocess.PIPE).stdout.decode().strip()
    return run(binary, "hash-password", input=answer.encode() + b"\n",
               stdout=subprocess.PIPE).stdout.decode().strip()


def make_certificate(args, stage, san):
    certificate, key = stage / "tls.crt", stage / "tls.key"
    if args.certificate:
        certificate.write_bytes(args.certificate.read_bytes())
        key.write_bytes(args.key.read_bytes())
    else:
        dependencies("openssl")
        run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-nodes", "-days", "365", "-subj", "/CN=nx-network-admin",
            "-addext", f"subjectAltName={san}", "-keyout", key, "-out", certificate,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificate, key)
    return certificate.read_bytes(), key.read_bytes()


def install_mihomo():
    def call(op, args):
        request = json.dumps({"version": 1, "op": op, "args": args})
        result = run("/usr/local/sbin/nx-network-agent", input=request, text=True, stdout=subprocess.PIPE)
        reply = json.loads(result.stdout)
        if reply.get("ok") is not True:
            raise InstallError(reply.get("error", "Mihomo installation failed"))
        return reply["result"]

    preview = call("mihomo.install.preview", {})
    call("mihomo.install.apply", {"revision": preview["revision"]})
    print("Mihomo installation confirmed.", flush=True)


def health(config, tls_name):
    address, _, port = config["listen"].rpartition(":")
    address = address.strip("[]")
    port = int(port)
    cert = Path(config["tls_cert"]).read_text().split("-----END CERTIFICATE-----", 1)[0]
    der = ssl.PEM_cert_to_DER_cert(cert + "-----END CERTIFICATE-----")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    name = tls_name or address
    for attempt in range(25):
        try:
            with socket.create_connection((address, port), timeout=2) as sock:
                with context.wrap_socket(sock, server_hostname=name) as tls:
                    if tls.getpeercert(binary_form=True) != der:
                        raise OSError("unexpected local TLS certificate")
                    tls.sendall(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                    with tls.makefile("rb") as response:
                        if response.readline(256).split()[1:2] != [b"200"]:
                            raise OSError("unexpected local health status")
            break
        except OSError:
            time.sleep(0.4)
    else:
        raise InstallError("Network Admin did not pass its local HTTPS health check")
    if ":" in name:
        name = f"[{name}]"
    print(f"Admin: https://{name}:{port}/")
    print("Certificate SHA-256: " + hashlib.sha256(der).hexdigest())


def trusted_directory(path, uid):
    if not path.exists() and not path.is_symlink():
        return False
    mode = path.lstat()
    if not stat.S_ISDIR(mode.st_mode) or mode.st_uid != uid or mode.st_mode & 0o022:
        raise InstallError("Controller directory has unexpected ownership or permissions")
    return True


def remove_controller(purge):
    installed = UNIT_PATH.exists()
    if installed and b"ExecStart=/usr/local/sbin/nx-network-admin\n" not in read_private(UNIT_PATH):
        raise InstallError("The systemd unit is not an NX Network Admin installation")
    if BINARY_PATH.exists() or BINARY_PATH.is_symlink():
        read_private(BINARY_PATH)
    removals = []
    if purge:
        try:
            uid = pwd.getpwnam(ACCOUNT).pw_uid
        except KeyError:
            uid = 0
        for path, owner in ((CONFIG_DIR, 0), (STATE_DIR, uid)):
            if trusted_directory(path, owner):
                removals.append(path)
    if installed:
        run("systemctl", "disable", "--now", UNIT)
        UNIT_PATH.unlink()
        run("systemctl", "daemon-reload")
    BINARY_PATH.unlink(missing_ok=True)
    if LOCAL_SUDO.is_file() and read_private(LOCAL_SUDO) == LOCAL_SUDO_CONTENTS:
        LOCAL_SUDO.unlink()
    for path in removals:
        shutil.rmtree(path)
    print("Removed NX Network Admin controller.")


def install_controller(args, stage, package):
    trusted_directory(CONFIG_DIR, 0)
    binary = verify_package(package, args.version)
    env, new_claim = environment(args)
    have_config = CONFIG.exists()
    updates = {}
    tls_name = args.tls_name
    if args.controller_only and not have_config:
        raise InstallError("Prepare the private configuration before a controller-only install")
    if have_config:
        config = json.loads(read_private(CONFIG))
        if args.opt.get("public_url"):
            listen, tls_name, _ = binding(args)
            if listen != config["listen"]:
                raise InstallError("The NX origin must match the private listen address of the existing installation")
            leaf = ssl._ssl._test_decode_cert(config["tls_cert"])
            san = "IP Address" if dns_or_ip(tls_name).startswith("IP:") else "DNS"
            if not any(kind == san and (dns_or_ip(value) == dns_or_ip(tls_name))
                       for kind, value in leaf.get("subjectAltName", ())):
                raise InstallError("The NX origin must match the existing TLS certificate")
        if new_claim and "admin_password" in args.opt:
            config["password_hash"] = password_hash(binary, args.opt["admin_password"])
            updates[CONFIG] = (json.dumps(config, indent=2).encode() + b"\n", 0o640)
    else:
        listen, tls_name, san = binding(args)
        password = password_hash(binary, args.opt.get("admin_password"))
        certificate, key = make_certificate(args, stage, san)
        config = {
            "listen": listen, "tls_cert": str(CERTIFICATE), "tls_key": str(KEY),
            "username": "admin", "password_hash": password, "state_dir": str(STATE_DIR),
            "hosts": [{"id": "local", "label": "Local host", "kind": "linux", "transport": "local"}],
        }
        updates[CONFIG] = (json.dumps(config, indent=2).encode() + b"\n", 0o640)
        updates[CERTIFICATE] = (certificate, 0o640)
        updates[KEY] = (key, 0o640)
    if args.panel_url or args.claim_code:
        updates[ENVIRONMENT] = (env, 0o600)
    if not args.controller_only:
        run(package / "install-host.sh", "--mode", "local", stdin=subprocess.DEVNULL, umask=0o022)
    try:
        account = pwd.getpwnam(ACCOUNT)
    except KeyError:
        run("useradd", "--system", "--user-group", "--home-dir", STATE_DIR,
            "--shell", "/usr/sbin/nologin", ACCOUNT)
        account = pwd.getpwnam(ACCOUNT)
    if Path(account.pw_dir) != STATE_DIR:
        raise InstallError("Service account has an unexpected home")
    trusted_directory(STATE_DIR, account.pw_uid)
    trusted_directory(CONFIG_DIR, 0)
    run("install", "-d", "-o", ACCOUNT, "-g", ACCOUNT, "-m", "0700", STATE_DIR)
    run("install", "-d", "-o", "root", "-g", ACCOUNT, "-m", "0750", CONFIG_DIR)
    if not args.controller_only and not args.skip_mihomo:
        install_mihomo()
    updates[BINARY_PATH] = (binary.read_bytes(), 0o755)
    updates[UNIT_PATH] = ((package / UNIT).read_bytes(), 0o644)
    previous = {}
    for path in updates:
        if path.exists() or path.is_symlink():
            data = read_private(path)
            mode = path.stat()
            previous[path] = (data, stat.S_IMODE(mode.st_mode), mode.st_gid)
    active = subprocess.run(["systemctl", "is-active", "--quiet", UNIT]).returncode == 0
    enabled = subprocess.run(["systemctl", "is-enabled", "--quiet", UNIT],
                             stderr=subprocess.DEVNULL).returncode == 0
    try:
        for path, (data, mode) in updates.items():
            group = account.pw_gid if mode == 0o640 else 0
            write_file(path, data, mode, group)
        run("systemctl", "daemon-reload")
        run("systemctl", "enable", UNIT)
        run("systemctl", "restart", UNIT)
        health(config, tls_name)
    except (InstallError, OSError, ValueError, subprocess.SubprocessError):
        subprocess.run(["systemctl", "stop", UNIT], check=False)
        if not enabled:
            subprocess.run(["systemctl", "disable", UNIT], check=False)
        for path in updates:
            if path in previous:
                write_file(path, *previous[path])
            else:
                path.unlink(missing_ok=True)
        run("systemctl", "daemon-reload")
        if active:
            run("systemctl", "start", UNIT)
        raise


def main():
    args = parse_arguments()
    if os.geteuid() != 0 or not Path("/run/systemd/system").is_dir():
        raise InstallError("Installation requires root and systemd")
    system = platform.freedesktop_os_release()
    if (system.get("ID"), system.get("VERSION_ID")) not in {("debian", "12"), ("debian", "13"), ("ubuntu", "24.04")}:
        raise InstallError("Use Debian 12/13 or Ubuntu 24.04")
    arch = {"x86_64": "amd64", "aarch64": "arm64"}.get(os.uname().machine)
    if arch is None:
        raise InstallError("Unsupported architecture")

    descriptor = os.open("/run/lock/nx-network-admin-install.lock", os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "wb") as lock:
        info = os.fstat(lock.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
            raise InstallError("Installer lock has unexpected ownership or permissions")
        fcntl.flock(lock, fcntl.LOCK_EX)
        if args.uninstall:
            remove_controller(args.purge)
        else:
            with tempfile.TemporaryDirectory(prefix="nx-network-admin-") as temporary:
                stage = Path(temporary)
                package = stage_release(args, Path(sys.argv[1]), stage, arch)
                install_controller(args, stage, package)


try:
    main()
except InstallError as error:
    print(f"install: {error}", file=sys.stderr)
    sys.exit(1)
except (OSError, ValueError, tarfile.TarError, subprocess.SubprocessError):
    print("install: installation failed. Check the package, system utilities and systemd journal.", file=sys.stderr)
    sys.exit(1)
PY
