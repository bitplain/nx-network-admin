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
        # Only bootstrap Python on a host with no evidence of local Mihomo.
        for path in /etc/mihomo /etc/systemd/system/mihomo.service /run/nx-managed-mihomo \
            /var/lib/nx-network-agent/mihomo/installation.json /etc/nx-network-agent/policy.json \
            /usr/local/bin/mihomo /usr/bin/mihomo /usr/local/sbin/mihomo /usr/sbin/mihomo; do
            if [ -e "$path" ] || [ -L "$path" ]; then
                printf '%s\n' "Review the existing host configuration and install Python 3 before continuing" >&2
                exit 1
            fi
        done
        state=$(systemctl show --property=LoadState --value mihomo.service 2>/dev/null || true)
        [ "$state" = not-found ] && ! command -v mihomo >/dev/null 2>&1 || {
            printf '%s\n' "Unable to establish a fresh Mihomo host. Install Python 3 before continuing." >&2
            exit 1
        }
        [ -r /proc/self/comm ] || {
            printf '%s\n' "Unable to inspect running processes. Install Python 3 before continuing." >&2
            exit 1
        }
        for process in /proc/[0-9]*/comm; do
            [ -e "$process" ] || continue
            if ! IFS= read -r name <"$process"; then
                [ ! -e "$process" ] && continue
                printf '%s\n' "Unable to inspect running processes. Install Python 3 before continuing." >&2
                exit 1
            fi
            if [ "$name" = mihomo ]; then
                printf '%s\n' "Detected a running Mihomo process. Install Python 3 before continuing." >&2
                exit 1
            fi
        done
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
import io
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
VIP_UNIT = ACCOUNT + "-vip.service"
FAKEIP_UNIT = "nx-network-fakeip.service"
VIP_UNIT_PATH = UNIT_PATH.with_name(VIP_UNIT)
VIP_CONFIG_DIR = Path("/etc/nx-network-vip")
BINARY_PATH = Path("/usr/local/sbin") / ACCOUNT
BUNDLE_DIR = Path("/opt") / ACCOUNT
CLUSTER_BUNDLE = BUNDLE_DIR / "cluster-bundle.tar.gz"
HA_CORE_PATH = BUNDLE_DIR / "mihomo-ha"
CONFIG_DIR = Path("/etc") / ACCOUNT
STATE_DIR = Path("/var/lib") / ACCOUNT
CONFIG = CONFIG_DIR / "controller.json"
ENVIRONMENT = CONFIG_DIR / "nx.env"
CERTIFICATE = CONFIG_DIR / "tls.crt"
KEY = CONFIG_DIR / "tls.key"
LOCAL_SUDO = Path("/etc/sudoers.d") / ACCOUNT
LOCAL_SUDO_CONTENTS = b'nx-network-admin ALL=(root) NOPASSWD: /usr/local/sbin/nx-network-agent ""\n'
HOST_POLICY = Path("/etc/nx-network-agent/policy.json")
HOST_MODULE_DIR = Path("/usr/local/lib/nx-network-agent")
MIHOMO_OWNER = Path("/var/lib/nx-network-agent/mihomo/installation.json")
BOOTSTRAP_STATE = MIHOMO_OWNER.parent.parent / "bootstrap-gateway.json"
HA_RECEIPT = BOOTSTRAP_STATE.with_name("cluster-ha.json")
ADOPT_FAKEIP_DROPIN = Path("/etc/systemd/system/mihomo.service.d/95-nx-network-admin-fakeip.conf")
VIP_CONFIG = VIP_CONFIG_DIR / "gateway.json"
MIHOMO_CONFIG = Path("/etc/mihomo/config.yaml")
MIHOMO_SECRET = MIHOMO_CONFIG.with_name("controller-secret")
MIHOMO_PROVIDER = MIHOMO_CONFIG.parent / "rules/nx-network-admin.yaml"
MIHOMO_RUNTIME = Path("/run/nx-managed-mihomo")
MIHOMO_UNIT = Path("/etc/systemd/system/mihomo.service")
MIHOMO_BINARIES = tuple(Path(directory) / "mihomo" for directory in (
    "/usr/local/bin", "/usr/bin", "/usr/local/sbin", "/usr/sbin",
))
WG_CONFIG = Path("/etc/wireguard/wg0.conf")
WG_DEVICE = Path("/sys/class/net/wg0")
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
OPTIONAL_LIMITS = {
    "host/adopt.py": 64 * 1024,
    "host/cluster.py": 128 * 1024,
    "host/cluster_wg.py": 128 * 1024,
    "host/gateway.py": 256 * 1024,
    "host/bootstrap.py": 128 * 1024,
    "host/cluster_mihomo.py": 256 * 1024,
    "host/cluster_ha.py": 256 * 1024,
    "host/cluster_update.py": 256 * 1024,
    "host/cluster_jobs.py": 32 * 1024,
    "host/subscriptions.py": 256 * 1024,
    "host/peer_routes.py": 64 * 1024,
    "THIRD_PARTY_NOTICES.txt": 256 * 1024,
    "install-observer.sh": 128 * 1024,
    "install-vip.sh": 128 * 1024,
    VIP_UNIT: 16 * 1024,
    FAKEIP_UNIT: 16 * 1024,
    "mihomo-ha": 60 * 1024 * 1024,
    "nx-network-observer.service": 16 * 1024,
    "observer.example.json": 64 * 1024,
    "SHA256SUMS.sig": 1024,
}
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
    parser.add_argument("--version", metavar="TAG", help="release tag, such as v0.1.7")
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
    parser.add_argument("--read-only", action="store_true", help="disable administrative changes in the controller")
    parser.add_argument("--deployment", choices=("auto", "router", "public"), default="auto")
    parser.add_argument("--wg-endpoint", metavar="HOST[:UDP_PORT]")
    parser.add_argument("--skip-mihomo", action="store_true")
    parser.add_argument("--allow-cluster-adoption", action="store_true", help="authorize the existing-cluster wizard")
    parser.add_argument("--subscription-select-group", choices=("NX-VPN",),
                        help="allow a dedicated subscription selector for existing Mihomo")
    parser.add_argument("--allow-rule-provider-create", action="store_true",
                        help="allow the creation of local rule providers for existing Mihomo")
    parser.add_argument("--uninstall", action="store_true")
    parser.add_argument("--purge", action="store_true", help="also delete the controller's configuration and state")
    args = parser.parse_args(argv)
    if args.allow_cluster_adoption and (args.controller_only or args.read_only or args.uninstall):
        raise InstallError("Cluster adoption needs the full local controller install")
    if args.subscription_select_group is not None and (args.controller_only or args.uninstall):
        raise InstallError("Enabling a subscription selector requires the full local install")
    if args.allow_rule_provider_create and (args.controller_only or args.uninstall):
        raise InstallError("Allowing new rule providers requires the full local install")
    if args.purge and not args.uninstall:
        raise InstallError("--purge requires --uninstall")
    if args.version is not None and not TAG.fullmatch(args.version):
        raise InstallError("Use a release tag, such as v0.1.7")
    if args.sha256 is not None and not DIGEST.fullmatch(args.sha256):
        raise InstallError("Expected a 64-character SHA-256 digest")
    if args.binary_file and not args.sha256:
        raise InstallError("--binary-file requires --sha256")
    if bool(args.certificate) != bool(args.key):
        raise InstallError("Provide both --certificate and --key")
    valid_options = {"https", "port", "public_url", "listen_address", "admin_password", "deployment", "wg_endpoint"}
    answers = {}
    for option in args.opt:
        name, sep, value = option.partition("=")
        if not sep or name not in valid_options or any(char in value for char in "\r\n\0"):
            raise InstallError("Unknown or invalid NX installation option")
        answers[name] = value
    if answers.get("https", "self-signed") != "self-signed":
        raise InstallError("The NX wizard supports self-signed HTTPS for this addon")
    args.opt = answers
    args.deployment = answers.get("deployment") or args.deployment
    args.wg_endpoint = answers.get("wg_endpoint") or args.wg_endpoint
    if args.deployment not in ("auto", "router", "public"):
        raise InstallError("Choose auto, router or public deployment")
    if args.panel_url:
        parse_origin(args.panel_url, ("http", "https"))
    if args.claim_code and not re.fullmatch(r"[A-Za-z0-9_-]{1,256}", args.claim_code):
        raise InstallError("Invalid NX claim code")
    return args


def run(*command, **kwargs):
    return subprocess.run(command, check=True, **kwargs)


def dependencies(*commands, allow_install=True):
    missing = {"curl": "curl", "openssl": "openssl"}
    packages = [missing[name] for name in commands if shutil.which(name) is None]
    if packages:
        if not allow_install:
            raise InstallError("Preparing existing Mihomo adoption requires installed packages: " + ", ".join(packages))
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


def authenticated_checksums(directory):
    sums = (directory / "SHA256SUMS").read_bytes()
    try:
        signature = base64.b64decode((directory / "SHA256SUMS.sig").read_bytes().strip(), validate=True)
    except ValueError as exc:
        raise InstallError("Invalid release checksum signature") from exc
    if len(signature) != 64:
        raise InstallError("Invalid release checksum signature")
    with tempfile.TemporaryDirectory(prefix="nx-network-signature-") as stage:
        directory = Path(stage)
        public = directory / "public-key.der"
        # RFC 8410 SubjectPublicKeyInfo prefix for an Ed25519 public key.
        public.write_bytes(bytes.fromhex("302a300506032b6570032100") + base64.b64decode(RELEASE_PUBLIC_KEY))
        data = directory / "signed-checksums"
        data.write_bytes(b"nx-addon SHA256SUMS v1\n" + sums)
        signature_file = directory / "signature"
        signature_file.write_bytes(signature)
        result = subprocess.run(
            ["openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER",
             "-inkey", public, "-in", data, "-sigfile", signature_file],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
    if result.returncode != 0:
        raise InstallError("Release checksum signature did not match the pinned developer key")
    return checksum_entries(sums)


def signed_checksum(stage, archive_name):
    expected = authenticated_checksums(stage).get(archive_name)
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


def stage_release(args, base, stage, arch, *, allow_dependency_install=True):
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
        dependencies("curl", allow_install=allow_dependency_install)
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
            dependencies("openssl", allow_install=allow_dependency_install)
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
        checksums = (authenticated_checksums(package) if (package / "SHA256SUMS.sig").exists()
                     else checksum_entries(sums.read_bytes()))
        expected_files = LIMITS.keys() - {"SHA256SUMS"}
        expected_files |= {name for name in OPTIONAL_LIMITS if name != "SHA256SUMS.sig" and (package / name).exists()}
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


def cluster_bundle(package):
    names = ["install-host.sh"]
    names.extend(name for name in ("install-vip.sh", UNIT, VIP_UNIT, FAKEIP_UNIT) if (package / name).is_file())
    names.extend(name for name in LIMITS.keys() | OPTIONAL_LIMITS.keys()
                 if name.startswith("host/") and (package / name).is_file())
    files = {name: (package / name).read_bytes() for name in sorted(names)}
    files["SHA256SUMS"] = "".join(
        f"{hashlib.sha256(data).hexdigest()}  {name}\n" for name, data in files.items()
    ).encode()
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w:gz", format=tarfile.USTAR_FORMAT) as archive:
        for name, data in files.items():
            entry = tarfile.TarInfo(name)
            entry.mode = 0o755 if name.endswith(".sh") else 0o644
            entry.size = len(data)
            archive.addfile(entry, io.BytesIO(data))
    return output.getvalue()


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


def host_request(op, args):
    request = json.dumps({"version": 1, "op": op, "args": args})
    result = run("/usr/local/sbin/nx-network-agent", input=request, text=True, stdout=subprocess.PIPE)
    reply = json.loads(result.stdout)
    if reply.get("ok") is not True:
        raise InstallError(reply.get("error", "Host setup failed"))
    return reply["result"]


def install_mihomo():
    preview = host_request("mihomo.install.preview", {})
    reply = host_request("mihomo.install.apply", {"revision": preview["revision"]})
    print("Mihomo installation confirmed.", flush=True)
    return reply["token"]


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


def systemd_properties():
    result = subprocess.run(
        ["systemctl", "show", "--property=LoadState,ActiveState,FragmentPath,MainPID,NeedDaemonReload,DropInPaths",
         "mihomo.service"], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=5,
    )
    return dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)


def live_mihomo_processes():
    processes = {}
    Path("/proc/self/comm").read_bytes()
    for comm in Path("/proc").glob("[0-9]*/comm"):
        try:
            if comm.read_bytes().strip() not in (b"mihomo", b"mihomo-ha"):
                continue
            process = comm.parent
            binary = (process / "exe").readlink()
            argv = (process / "cmdline").read_bytes().rstrip(b"\0").split(b"\0")
            processes[int(process.name)] = (binary, argv)
        except (FileNotFoundError, ProcessLookupError):
            continue
    return processes


def present(path):
    try:
        path.lstat()
    except FileNotFoundError:
        return False
    return True


def inspect_file(path, limit, *, private=False, executable=False, contents=False, digest=False):
    if path.resolve() != path:
        raise ValueError("Unexpected path")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags), "rb") as source:
        info = os.fstat(source.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & (0o077 if private else 0o022)
                or (executable and not info.st_mode & 0o100)
                or not 0 < info.st_size <= limit):
            raise ValueError("Unexpected file ownership, type, permissions, or size")
        if digest:
            return hashlib.file_digest(source, "sha256").hexdigest()
        if contents:
            raw = source.read(limit + 1)
            if len(raw) > limit:
                raise ValueError("Unexpected file size")
            return raw
    return None


def uses_expected_config(argv, expected=None, home_dir=None):
    home, config = None, None
    options = iter(argv[1:])
    for option in options:
        name, separator, value = option.partition(b"=")
        if name in (b"-d", b"--d") and home is None:
            home = value if separator else next(options, None)
        elif name in (b"-f", b"--f") and config is None:
            config = value if separator else next(options, None)
        else:
            return False
    allowed = (os.fsencode(expected),) if expected else (None, os.fsencode(MIHOMO_CONFIG))
    return home == os.fsencode(home_dir or MIHOMO_CONFIG.parent) and config in allowed


def validate_managed_overlay():
    if not trusted_directory(HOST_MODULE_DIR, os.geteuid()):
        raise ValueError("Managed Mihomo host module is missing")
    inspect_file(HOST_MODULE_DIR / "mihomo.py", 256 * 1024)
    run(sys.executable, "-I", "-c", """
import sys
sys.path.insert(0, sys.argv[1])
import mihomo
mihomo._check_subscription_files(mihomo._subscription_state())
""", str(HOST_MODULE_DIR), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL, timeout=12)


def detect_mihomo():
    ambiguous = ("ambiguous", None)
    try:
        service = systemd_properties()
        processes = live_mihomo_processes()
        load = service.get("LoadState")
        if present(MIHOMO_OWNER):
            owner = json.loads(inspect_file(MIHOMO_OWNER, 4096, private=True, contents=True))
            hashes = owner.get("files") if isinstance(owner, dict) else None
            if (not isinstance(hashes, dict) or set(hashes) != {"binary", "config", "provider", "unit"}
                    or not all(isinstance(value, str) and DIGEST.fullmatch(value) for value in hashes.values())
                    or not isinstance(owner.get("version"), str) or not TAG.fullmatch(owner["version"])
                    or load != "loaded" or service.get("FragmentPath") != str(MIHOMO_UNIT)
                    or service.get("NeedDaemonReload") != "no"):
                return ambiguous
            binary = MIHOMO_BINARIES[0]
            for key, path, limit in (("binary", binary, 96 * 1024 * 1024),
                                     ("config", MIHOMO_CONFIG, 4 * 1024 * 1024),
                                     ("unit", MIHOMO_UNIT, 16 * 1024)):
                if inspect_file(path, limit, executable=key == "binary", digest=True) != hashes[key]:
                    return ambiguous
            # Operators may edit the managed provider. Its original hash is not
            # proof of current ownership, but it must still be a trusted file.
            inspect_file(MIHOMO_PROVIDER, 4 * 1024 * 1024)
            dropins = service.get("DropInPaths", "").split()
            overlay = None
            if dropins:
                expected = MIHOMO_UNIT.with_suffix(".service.d") / "90-nx-network-admin-subscriptions.conf"
                if dropins != [str(expected)]:
                    return ambiguous
                validate_managed_overlay()
                overlay = MIHOMO_CONFIG.with_name("nx-network-admin-subscriptions.json")
            if processes:
                main_pid = int(service.get("MainPID", "0"))
                if set(processes) != {main_pid}:
                    return ambiguous
                live_binary, argv = processes[main_pid]
                if live_binary != binary or not uses_expected_config(argv, overlay or MIHOMO_CONFIG, MIHOMO_RUNTIME):
                    return ambiguous
            return "addon-managed", binary

        evidence = (*MIHOMO_BINARIES, MIHOMO_CONFIG.parent, MIHOMO_RUNTIME, MIHOMO_UNIT)
        if (load == "not-found" and not processes and not any(present(path) for path in evidence)
                and not shutil.which("mihomo")):
            return "fresh", None
        if (load != "loaded" or service.get("ActiveState") != "active"
                or service.get("NeedDaemonReload") != "no"):
            return ambiguous
        main_pid = int(service.get("MainPID", "0"))
        if main_pid <= 1 or set(processes) != {main_pid}:
            return ambiguous
        binary, argv = processes[main_pid]
        if binary == HA_CORE_PATH:
            # Updating a migrated controller must neither restage nor restart its
            # active Mihomo core. Accept only the binary bound to a root receipt.
            receipt = json.loads(inspect_file(HA_RECEIPT, 32768, private=True, contents=True))
            if receipt.get("adopt") is not True or str(ADOPT_FAKEIP_DROPIN) not in service.get("DropInPaths", "").split():
                return ambiguous
            expected = receipt.get("fakeip_kernel")
            if not isinstance(expected, str) or not DIGEST.fullmatch(expected):
                return ambiguous
            if inspect_file(HA_CORE_PATH, 96 * 1024 * 1024, executable=True, digest=True) != expected:
                return ambiguous
            host_policy = json.loads(inspect_file(HOST_POLICY, 65536, private=True, contents=True))
            binary = Path(host_policy["mihomo"].get("binary", str(MIHOMO_BINARIES[0])))
        if binary not in MIHOMO_BINARIES or not uses_expected_config(argv):
            return ambiguous
        inspect_file(binary, 96 * 1024 * 1024, executable=True)
        inspect_file(MIHOMO_CONFIG, 4 * 1024 * 1024)
        inspect_file(MIHOMO_SECRET, 4096, private=True)
        return "existing", binary
    except (KeyError, TypeError, OSError, ValueError, subprocess.SubprocessError):
        return ambiguous


def local_install_preflight():
    mode, binary = detect_mihomo()
    if mode == "ambiguous":
        raise InstallError("Unable to identify the local Mihomo installation. Review its service, executable and configuration.")
    policy = None
    if present(HOST_POLICY.parent):
        trusted_directory(HOST_POLICY.parent, os.geteuid())
        if HOST_POLICY.parent.stat().st_mode & 0o077:
            raise InstallError("The host policy directory must be root-only")
    if present(HOST_POLICY):
        try:
            policy = json.loads(inspect_file(HOST_POLICY, 65536, private=True, contents=True))
        except (OSError, ValueError) as error:
            raise InstallError("The existing root-only host policy must be valid JSON") from error
        if not isinstance(policy, dict) or not isinstance(policy.get("mihomo", {}), dict):
            raise InstallError("The existing host policy must contain a valid Mihomo configuration")
        scopes = policy.get("write_scopes")
        if scopes is not None and (not isinstance(scopes, list) or
                                   any(scope not in ("wireguard", "mihomo") for scope in scopes)):
            raise InstallError("The existing host policy contains invalid write scopes")
        if mode == "existing" and policy.get("mihomo", {}).get("allow_install") is True:
            raise InstallError("Disable Mihomo installation in the existing host policy before adopting a local service")
    return mode, binary, policy


def existing_wireguard():
    if present(WG_CONFIG):
        try:
            inspect_file(WG_CONFIG, 4 * 1024 * 1024, private=True)
        except (OSError, ValueError):
            return False
        return True
    if WG_DEVICE.is_dir():
        try:
            check = run("/usr/bin/wg", "show", "interfaces", stdin=subprocess.DEVNULL,
                        capture_output=True, timeout=5)
            return b"wg0" in check.stdout.split()
        except (OSError, subprocess.SubprocessError):
            return False
    return False


def prepare_local_policy(preflight, package, stage, *, read_only=False):
    mode, binary, policy = preflight
    if policy is not None:
        return None, policy
    if mode == "existing":
        sys.path.insert(0, str(package / "host"))
        try:
            from adopt import policy_for
            policy = policy_for(MIHOMO_CONFIG, MIHOMO_SECRET, binary,
                                wg0=existing_wireguard())
        except ModuleNotFoundError as error:
            if error.name == "yaml":
                raise InstallError("Co-host adoption requires the python3-yaml package for read-only preflight") from error
            raise InstallError("The release does not support existing local Mihomo adoption") from error
        except (OSError, ValueError) as error:
            raise InstallError("Could not verify the existing Mihomo configuration and authenticated loopback API") from error
        finally:
            sys.path.pop(0)
    elif read_only:
        policy = {"writes_enabled": False, "write_scopes": [],
                  "wg": {"interfaces": ["wg0"] if existing_wireguard() else []},
                  "mihomo": {"allow_install": False}}
    else:
        policy = {
            "writes_enabled": True, "wg": {"interfaces": []},
            "mihomo": {"allow_install": True},
        }
        if (package / "host/cluster.py").is_file():
            policy["cluster"] = {"allow_create": True}
            policy["wg"]["allow_new_interfaces"] = True
        if (package / "host/gateway.py").is_file():
            policy["wg"]["allow_gateway"] = True
        if (package / "host/bootstrap.py").is_file():
            policy["bootstrap"] = {"allow_setup": True}
    path = stage / "host-policy.json"
    path.write_text(json.dumps(policy, indent=2) + "\n")
    return path, policy


def should_install_mihomo(args, mode, policy):
    if args.skip_mihomo or mode != "fresh" or policy.get("writes_enabled") is not True:
        return False
    scopes = policy.get("write_scopes")
    if scopes is not None and "mihomo" not in scopes:
        return False
    config = policy.get("mihomo", {})
    return config.get("allow_install") is True and not config.keys() & {
        "binary", "config", "home", "controller", "providers",
    }


def bootstrap_pending():
    if not present(BOOTSTRAP_STATE):
        return False
    state = json.loads(inspect_file(BOOTSTRAP_STATE, 32768, private=True, contents=True))
    return state.get("phase") == "preparing"


def update_replica(package, stage, version):
    if not present(HA_RECEIPT):
        return
    role = json.loads(inspect_file(HA_RECEIPT, 32768, private=True, contents=True)).get("replica")
    if role is True:
        return
    if role is not False:
        raise InstallError("Invalid paired installation state")
    current = run(BINARY_PATH, "version", capture_output=True, text=True).stdout.strip()
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", current) or tuple(map(int, current.split("."))) < (0, 1, 7):
        raise InstallError("Prepare both nodes with the managed update helper before updating the pair")
    if not (package / "SHA256SUMS.sig").is_file():
        raise InstallError("A paired update requires signed package checksums")
    tag = version or "v" + json.loads((package / "nx-addon.json").read_bytes())["version"]
    arch = {"x86_64": "amd64", "aarch64": "arm64"}[os.uname().machine]
    name = f"{ACCOUNT}-linux-{arch}"
    archive = stage / (name + ".tar.gz")
    if not archive.exists():
        files = authenticated_checksums(package).keys() | {"SHA256SUMS", "SHA256SUMS.sig"}
        with tarfile.open(archive, "w:gz", format=tarfile.USTAR_FORMAT) as output:
            for filename in sorted(files):
                output.add(package / filename, arcname=name + "/" + filename, recursive=False)
    print(f"Updating standby to {tag} before restarting the main addon.", flush=True)
    with archive.open("rb") as payload:
        run("runuser", "-u", ACCOUNT, "--", BINARY_PATH, "replica-update", "--config", CONFIG,
            "--version", tag, stdin=payload, timeout=280)


def wait_for_vip_listener(address):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        pid = run("systemctl", "show", "--property=MainPID", "--value", VIP_UNIT,
                  capture_output=True, text=True, timeout=5).stdout.strip()
        if pid.isdecimal() and pid != "0":
            sockets = run("ss", "-Hlnpt", capture_output=True, text=True, timeout=5).stdout
            for row in sockets.splitlines():
                fields = row.split()
                if len(fields) >= 5 and fields[3] == address and re.search(r"\bpid=" + pid + r"[,)]", row):
                    return
        time.sleep(0.25)
    raise InstallError("VIP gateway listener did not recover after the update")


def remove_controller(purge):
    installed = UNIT_PATH.exists()
    if installed and b"ExecStart=/usr/local/sbin/nx-network-admin\n" not in read_private(UNIT_PATH):
        raise InstallError("The systemd unit is not an NX Network Admin installation")
    if BINARY_PATH.exists() or BINARY_PATH.is_symlink():
        read_private(BINARY_PATH)
    if trusted_directory(BUNDLE_DIR, 0) and present(CLUSTER_BUNDLE):
        read_private(CLUSTER_BUNDLE)
    vip_installed = present(VIP_UNIT_PATH)
    if vip_installed and b"ExecStart=/usr/local/sbin/nx-network-admin vip-gateway " not in read_private(VIP_UNIT_PATH):
        raise InstallError("The VIP systemd unit is not an NX Network Admin installation")
    removals = []
    if purge:
        try:
            uid = pwd.getpwnam(ACCOUNT).pw_uid
        except KeyError:
            uid = 0
        for path, owner in ((CONFIG_DIR, 0), (STATE_DIR, uid), (VIP_CONFIG_DIR, 0)):
            if trusted_directory(path, owner):
                removals.append(path)
    if vip_installed:
        run("systemctl", "disable", "--now", VIP_UNIT)
        VIP_UNIT_PATH.unlink()
    if installed:
        run("systemctl", "disable", "--now", UNIT)
        UNIT_PATH.unlink()
    if installed or vip_installed:
        run("systemctl", "daemon-reload")
    BINARY_PATH.unlink(missing_ok=True)
    CLUSTER_BUNDLE.unlink(missing_ok=True)
    if LOCAL_SUDO.is_file() and read_private(LOCAL_SUDO) == LOCAL_SUDO_CONTENTS:
        LOCAL_SUDO.unlink()
    for path in removals:
        shutil.rmtree(path)
    print("Removed NX Network Admin controller.")


def install_controller(args, stage, package, preflight):
    trusted_directory(CONFIG_DIR, 0)
    if (package / "SHA256SUMS.sig").is_file():
        dependencies("openssl", allow_install=preflight is not None and preflight[0] == "fresh")
    binary = verify_package(package, args.version)
    provision_mihomo = False
    resume_bootstrap = False
    helper_options = []
    adopted_policy = None
    if preflight is not None:
        policy_file, policy = prepare_local_policy(preflight, package, stage, read_only=args.read_only)
        if args.allow_cluster_adoption or args.subscription_select_group is not None or args.allow_rule_provider_create:
            if preflight[0] != "existing":
                raise InstallError("These policy options require independently managed Mihomo")
            policy = dict(policy)
            if args.allow_cluster_adoption:
                policy["cluster"] = {**policy.get("cluster", {}), "allow_adopt": True}
            if args.subscription_select_group is not None:
                mihomo_policy = dict(policy.get("mihomo", {}))
                previous = mihomo_policy.get("subscription_select_group")
                if "subscription_groups" in mihomo_policy or previous not in (None, args.subscription_select_group):
                    raise InstallError("The existing subscription group policy must be migrated explicitly")
                mihomo_policy["subscription_select_group"] = args.subscription_select_group
                policy["mihomo"] = mihomo_policy
            if args.allow_rule_provider_create:
                policy["mihomo"] = {**policy.get("mihomo", {}), "allow_rule_provider_create": True}
            if policy_file is None:
                adopted_policy = (json.dumps(policy, indent=2).encode() + b"\n", 0o600)
            else:
                Path(policy_file).write_text(json.dumps(policy, indent=2) + "\n")
        if policy_file is not None:
            helper_options = ["--policy", policy_file]
        if (package / "host/cluster.py").is_file() and preflight[0] == "fresh" and policy.get("cluster", {}).get("allow_create") is True:
            helper_options.append("--cluster-dependencies")
        if (package / "host/gateway.py").is_file() and preflight[0] == "fresh" and policy.get("wg", {}).get("allow_gateway") is True:
            helper_options.append("--gateway-dependencies")
        provision_mihomo = should_install_mihomo(args, preflight[0], policy)
        if (preflight[0] == "addon-managed" and not args.read_only and not args.skip_mihomo
                and policy.get("bootstrap", {}).get("allow_setup") is True):
            resume_bootstrap = bootstrap_pending()
        print(f"Local Mihomo: {preflight[0]}", flush=True)
    env, new_claim = environment(args)
    have_config = CONFIG.exists()
    updates = {}
    if adopted_policy is not None:
        updates[HOST_POLICY] = adopted_policy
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
        password_changed = new_claim and "admin_password" in args.opt
        read_only_changed = args.read_only and config.get("read_only") is not True
        if password_changed:
            config["password_hash"] = password_hash(binary, args.opt["admin_password"])
        if read_only_changed:
            config["read_only"] = True
        if password_changed or read_only_changed:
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
        if args.read_only:
            config["read_only"] = True
        updates[CONFIG] = (json.dumps(config, indent=2).encode() + b"\n", 0o640)
        updates[CERTIFICATE] = (certificate, 0o640)
        updates[KEY] = (key, 0o640)
    if args.panel_url or args.claim_code:
        updates[ENVIRONMENT] = (env, 0o600)
    if preflight is not None and local_install_preflight() != preflight:
        raise InstallError("The local Mihomo installation or host policy changed during preflight")
    vip_address = None
    if present(VIP_UNIT_PATH):
        if b"ExecStart=/usr/local/sbin/nx-network-admin vip-gateway " not in read_private(VIP_UNIT_PATH):
            raise InstallError("The VIP systemd unit is not an NX Network Admin installation")
        if subprocess.run(["systemctl", "is-active", "--quiet", VIP_UNIT]).returncode == 0:
            run(binary, "vip-gateway", "--check", "--config", VIP_CONFIG, stdin=subprocess.DEVNULL)
            vip_address = json.loads(inspect_file(VIP_CONFIG, 65536, contents=True))["listen"]
            updates[VIP_UNIT_PATH] = ((package / VIP_UNIT).read_bytes(), 0o644)
    if have_config and not args.controller_only:
        update_replica(package, stage, args.version)
    if not args.controller_only:
        run(package / "install-host.sh", "--mode", "local", *helper_options,
            stdin=subprocess.DEVNULL, umask=0o022)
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
    if not trusted_directory(BUNDLE_DIR, 0):
        BUNDLE_DIR.mkdir(mode=0o755)
        BUNDLE_DIR.chmod(0o755)
    run("install", "-d", "-o", ACCOUNT, "-g", ACCOUNT, "-m", "0700", STATE_DIR)
    run("install", "-d", "-o", "root", "-g", ACCOUNT, "-m", "0750", CONFIG_DIR)
    updates[BINARY_PATH] = (binary.read_bytes(), 0o755)
    if (package / "mihomo-ha").is_file() and not present(ADOPT_FAKEIP_DROPIN):
        if not (package / "SHA256SUMS.sig").is_file():
            raise InstallError("The bundled Mihomo build must be signed")
        updates[HA_CORE_PATH] = ((package / "mihomo-ha").read_bytes(), 0o755)
    if (package / "host/cluster.py").is_file():
        updates[CLUSTER_BUNDLE] = (cluster_bundle(package), 0o644)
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
    mihomo_receipt = None
    gateway = None
    try:
        if provision_mihomo:
            mihomo_receipt = install_mihomo()
        for path, (data, mode) in updates.items():
            group = account.pw_gid if mode == 0o640 else 0
            write_file(path, data, mode, group)
        run("systemctl", "daemon-reload")
        run("systemctl", "enable", UNIT)
        run("systemctl", "restart", UNIT)
        health(config, tls_name)
        if vip_address:
            run("systemctl", "restart", VIP_UNIT)
            wait_for_vip_listener(vip_address)
        fresh_bootstrap = (provision_mihomo and not have_config and not existing_wireguard()
                           and policy.get("bootstrap", {}).get("allow_setup") is True)
        if fresh_bootstrap or resume_bootstrap:
            inputs = {"deployment": args.deployment}
            if args.wg_endpoint:
                inputs["endpoint"] = args.wg_endpoint
            gateway = host_request("bootstrap.apply", inputs)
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
        if vip_address:
            run("systemctl", "restart", VIP_UNIT)
            wait_for_vip_listener(vip_address)
        if mihomo_receipt:
            try:
                host_request("mihomo.rollback", {"token": mihomo_receipt})
            except InstallError as error:
                raise InstallError("Fresh Mihomo setup could not be fully rolled back") from error
        raise
    if gateway:
        print(f"WireGuard {gateway['interface']} UDP {gateway['port']}, endpoint {gateway['endpoint']}", flush=True)
        print(f"WireGuard DNS {gateway['dns_address']}", flush=True)
        if gateway.get("lan_address"):
            print(f"LAN DNS {gateway['lan_address']}; route {gateway['fake_ip_range']} via this address", flush=True)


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

    preflight = None if args.uninstall or args.controller_only else local_install_preflight()
    descriptor = os.open("/run/lock/nx-network-admin-install.lock", os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "wb") as lock:
        info = os.fstat(lock.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
            raise InstallError("Installer lock has unexpected ownership or permissions")
        fcntl.flock(lock, fcntl.LOCK_EX)
        if args.uninstall:
            remove_controller(args.purge)
        else:
            if preflight is not None and local_install_preflight() != preflight:
                raise InstallError("The local Mihomo installation or host policy changed while awaiting the installer lock")
            with tempfile.TemporaryDirectory(prefix="nx-network-admin-") as temporary:
                stage = Path(temporary)
                package = stage_release(args, Path(sys.argv[1]), stage, arch,
                                        allow_dependency_install=preflight is None or preflight[0] != "existing")
                install_controller(args, stage, package, preflight)


if __name__ == "__main__":
    try:
        main()
    except InstallError as error:
        print(f"install: {error}", file=sys.stderr)
        sys.exit(1)
    except (OSError, ValueError, tarfile.TarError, subprocess.SubprocessError):
        print("install: installation failed. Check the package, system utilities and systemd journal.", file=sys.stderr)
        sys.exit(1)
PY
