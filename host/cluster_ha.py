"""Provision the cluster HTTPS entry, controller replicas and local Fake-IP broker."""

import base64
import grp
import hashlib
import io
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import socket
import stat
import subprocess
import sys
import tarfile
import tempfile
import time

if __package__:
    from . import adopt, cluster, mihomo
else:
    import adopt
    import cluster
    import mihomo


ROOT = Path("/var/lib/nx-network-agent")
RECEIPT = ROOT / "cluster-ha.json"
BUNDLE = Path("/opt/nx-network-admin/cluster-bundle.tar.gz")
ADMIN = "nx-network-admin"
RPC = "nx-network-rpc"
ADMIN_CONFIG = Path("/etc") / ADMIN
ADMIN_STATE = Path("/var/lib") / ADMIN
ADMIN_BINARY = Path("/usr/local/sbin") / ADMIN
VIP_CONFIG = Path("/etc/nx-network-vip")
FAKEIP_CONFIG = mihomo.FAKEIP_MARKER.parent
FAKEIP_DB = Path("/var/lib/nx-network-fakeip")
FAKEIP_KERNEL = BUNDLE.with_name("mihomo-ha")
FAKEIP_BROKER = Path("/usr/local/lib/nx-network-agent/fakeip-broker")
FAKEIP_BACKUP = FAKEIP_CONFIG / "before"
ADOPT_BACKUP = ROOT / "adoption-before"
ADOPT_FAKEIP_UNIT = Path("/etc/systemd/system/mihomo.service.d/95-nx-network-admin-fakeip.conf")
FAKEIP_PORT = 19445
FAKEIP_UNIT = mihomo.FAKEIP_UNIT
FAKEIP_GROUP = mihomo.FAKEIP_GROUP
UNIT_DIR = Path("/etc/systemd/system")
BACKEND_UNIT = ADMIN + ".service"
VIP_UNIT = ADMIN + "-vip.service"
RPC_HOME = Path("/var/lib") / RPC
RPC_SUDO = Path("/etc/sudoers.d") / RPC
RPC_AUTH = RPC_HOME / ".ssh/authorized_keys"
HOST_POLICY = Path("/etc/nx-network-agent/policy.json")
ID = re.compile(r"[a-z0-9][a-z0-9_-]{0,31}")
USER = re.compile(r"[a-z_][a-z0-9_-]{0,31}")
KEY = re.compile(r"ssh-ed25519 ([A-Za-z0-9+/]{68})")
HEX = re.compile(r"[a-f0-9]{64}")
PIN = re.compile(r"\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}")
RPC_RULE = b'Defaults:nx-network-rpc env_keep += "SSH_ORIGINAL_COMMAND"\nnx-network-rpc ALL=(root) NOPASSWD: /usr/local/sbin/nx-network-agent ""\n'
SAFE_ENV = {
    "PATH": "/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin",
    "LC_ALL": "C",
}
COMMON_FIELDS = {
    "token", "vip", "primary", "standby", "port", "interface",
    "primary_leaf", "standby_leaf", "vip_cert", "vip_key",
}
REPLICA_FIELDS = COMMON_FIELDS | {
    "primary_ssh_port", "primary_id", "primary_label", "standby_label", "username",
    "password_hash", "primary_host_key", "peer_key", "standby_key", "binary_digest",
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def checked(*args, timeout=45, data=None):
    try:
        return subprocess.run(args, env=SAFE_ENV, input=data, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, timeout=timeout, check=True).stdout
    except (OSError, subprocess.SubprocessError):
        raise ValueError(f"HA setup command failed ({Path(args[0]).name})") from None


def private_path(path, *, size=128 << 10):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
                "HA source files must be trusted regular files")
        raw = stream.read(size + 1)
    require(0 < len(raw) <= size, "HA source file is empty or too large")
    return raw


def write(path, raw, mode, group=0, uid=0, *, replace=False):
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".nx-ha-", delete=False) as out:
        stage = Path(out.name)
    try:
        with stage.open("wb") as out:
            out.write(raw)
            out.flush()
            os.fchown(out.fileno(), uid, group)
            os.fchmod(out.fileno(), mode)
            os.fsync(out.fileno())
        if replace:
            os.replace(stage, path)
        else:
            os.link(stage, path, follow_symlinks=False)
    finally:
        stage.unlink(missing_ok=True)


def exists(path):
    try:
        path.lstat()
        return True
    except FileNotFoundError:
        return False


def text(value, limit):
    require(isinstance(value, str) and 0 < len(value) <= limit and "\x00" not in value,
            "Invalid or oversized HA value")
    return value


def number(value):
    require(type(value) is int and 1 <= value <= 65535, "Invalid HA port")
    return value


def ssh_key(value):
    match = KEY.fullmatch(text(value, 100))
    require(match is not None, "Expected one normalized Ed25519 public key")
    raw = base64.b64decode(match[1], validate=True)
    require(len(raw) == 51 and raw.startswith(b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"),
            "Invalid Ed25519 public key")
    return value


def pem(value, kind):
    value = text(value, 32 << 10)
    require(value.isascii() and value.startswith(f"-----BEGIN {kind}-----\n")
            and f"-----END {kind}-----" in value, "Invalid HA PEM input")
    return value.encode("ascii")


def trusted_bundle(source, destination, *, replica=False, fakeip=False):
    files = {"install-vip.sh", VIP_UNIT}
    if replica:
        files.update(("install-host.sh", BACKEND_UNIT))
    if fakeip:
        files.add(FAKEIP_UNIT)
    copies = {}
    with tarfile.open(fileobj=io.BytesIO(private_path(source, size=2 << 20)), mode="r:gz") as archive:
        for member in archive:
            if member.name not in files | {"SHA256SUMS"}:
                continue
            require(member.name not in copies and member.isfile() and 0 < member.size <= (128 << 10),
                    "Invalid HA package member")
            with archive.extractfile(member) as stream:
                copies[member.name] = stream.read()
        require(files | {"SHA256SUMS"} == copies.keys(), "HA package is incomplete")
        sums = dict(line.split("  ", 1)[::-1] for line in copies.pop("SHA256SUMS").decode().splitlines())
        for name, data in copies.items():
            require(sums.get(name) == hashlib.sha256(data).hexdigest(), "HA package checksum mismatch")
            write(destination / name, data, 0o700 if name.endswith(".sh") else 0o600)
        if replica:
            for member in archive.getmembers():
                if not re.fullmatch(r"host/[a-z0-9_]+\.py", member.name):
                    continue
                require(member.isfile() and 0 < member.size <= (256 << 10), "Invalid host helper package member")
                with archive.extractfile(member) as stream:
                    data = stream.read()
                require(sums.get(member.name) == hashlib.sha256(data).hexdigest(), "HA host helper checksum mismatch")
                path = destination / member.name
                path.parent.mkdir(mode=0o700, exist_ok=True)
                write(path, data, 0o600)


def preflight(args, *, replica=False):
    fields = REPLICA_FIELDS if replica else COMMON_FIELDS | {"peer_public"}
    fakeip_fields = {"fakeip_token", "mihomo_digest"} if replica else {"fakeip_token"}
    if args.get("adopt") is True:
        fields.add("adopt")
        if replica:
            fields.add("primary_public")
            if "standby_revision" in args:
                fields.add("standby_revision")
    require(set(args) in (fields, fields | fakeip_fields), "Invalid HA installation arguments")
    if "fakeip_token" in args:
        require(isinstance(args["fakeip_token"], str) and HEX.fullmatch(args["fakeip_token"]),
                "Invalid Fake-IP peer token")
        require(not any(exists(p) for p in (FAKEIP_CONFIG, FAKEIP_DB, FAKEIP_BROKER, UNIT_DIR / FAKEIP_UNIT)),
                "An existing Fake-IP registry must be preserved")
    cluster.validate_token(args["token"])
    require(number(args["port"]) >= 1024, "HA requires an unprivileged HTTPS port")
    local, peer = ("standby", "primary") if replica else ("primary", "standby")
    pair = cluster.Pair.parse({"interface": args["interface"], "vip": args["vip"],
                               "address": args[local], "peer_address": args[peer]})
    lan, _, _, _ = cluster.address_facts(pair)
    addresses = json.loads(checked("ip", "-j", "-4", "address", "show", "dev", lan))
    prefixes = [
        ipaddress.IPv4Interface(f'{pair.address}/{entry["prefixlen"]}').network
        for link in addresses for entry in link.get("addr_info", []) if entry.get("local") == pair.address
    ]
    require(len(prefixes) == 1, "Could not determine a private client subnet for HTTPS")
    require(not any(exists(p) for p in (RECEIPT, VIP_CONFIG, UNIT_DIR / VIP_UNIT)),
            "A VIP admin installation already exists on this node")
    files = {}
    for name, kind in (("primary_leaf", "CERTIFICATE"), ("standby_leaf", "CERTIFICATE"),
                       ("vip_cert", "CERTIFICATE"), ("vip_key", "PRIVATE KEY")):
        files[name] = pem(args[name], kind)
    return pair, prefixes[0], files


def begin(args, *, replica, public_key="", policy=None, kernel_digest=None, kernel_created=False):
    state = {"token": args["token"], "replica": replica, "public_key": public_key}
    if args.get("adopt") is True:
        state["adopt"] = True
        state["kernel_created"] = kernel_created
    if kernel_digest:
        state["fakeip_kernel"] = kernel_digest
    if policy is not None:
        before, after = policy
        state["policy_before"] = base64.b64encode(before).decode("ascii")
        state["policy_after"] = hashlib.sha256(after).hexdigest()
    write(RECEIPT, json.dumps(state).encode() + b"\n", 0o600)


def configure_gateway(source, pair, network, files, port, *, replica, allow_writes=False):
    for name, data in files.items():
        write(source / name, data, 0o600)
    local_leaf, peer_leaf = ("standby_leaf", "primary_leaf") if replica else ("primary_leaf", "standby_leaf")
    checked("/bin/sh", str(source / "install-vip.sh"),
            "--listen", f"{pair.vip}:{port}", "--local", f"{pair.address}:{port}",
            "--local-cert", str(source / local_leaf), "--peer", f"{pair.peer_address}:{port}",
            "--peer-cert", str(source / peer_leaf), "--tls-cert", str(source / "vip_cert"),
            "--tls-key", str(source / "vip_key"), "--allow-client", str(network),
            *(("--allow-writes",) if allow_writes else ()), timeout=75)


def fakeip_kernel(path):
    raw = private_path(path, size=60 << 20)
    require(raw.startswith(b"\x7fELF"), "Managed Fake-IP kernel is not an ELF executable")
    return raw


def configure_fakeip(source, pair, files, token, *, replica):
    try:
        group = grp.getgrnam(FAKEIP_GROUP)
    except KeyError:
        checked("groupadd", "--system", FAKEIP_GROUP)
        group = grp.getgrnam(FAKEIP_GROUP)
    require(group.gr_gid != 0 and not group.gr_mem, "Unexpected Fake-IP socket access group")
    account = pwd.getpwnam(ADMIN)
    config = json.loads(private_path(ADMIN_CONFIG / "controller.json"))
    FAKEIP_CONFIG.mkdir(mode=0o750)
    os.chown(FAKEIP_CONFIG, 0, account.pw_gid)
    FAKEIP_CONFIG.chmod(0o750)
    broker = private_path(ADMIN_BINARY, size=40 << 20)
    write(FAKEIP_CONFIG / "broker.sha256", hashlib.sha256(broker).hexdigest().encode("ascii"), 0o600)
    write(FAKEIP_BROKER, broker, 0o755)
    local_cert = FAKEIP_CONFIG / "local.crt"
    local_key = FAKEIP_CONFIG / "local.key"
    peer_cert = FAKEIP_CONFIG / "peer.crt"
    write(local_cert, files["standby_leaf" if replica else "primary_leaf"], 0o640, account.pw_gid)
    write(local_key, private_path(Path(config["tls_key"])), 0o640, account.pw_gid)
    write(peer_cert, files["primary_leaf" if replica else "standby_leaf"], 0o640, account.pw_gid)
    settings = {
        "socket": mihomo.FAKEIP_SOCKET, "state_dir": str(FAKEIP_DB),
        "listen": f"{pair.address}:{FAKEIP_PORT}", "peer": f"{pair.peer_address}:{FAKEIP_PORT}",
        "tls_cert": str(local_cert), "tls_key": str(local_key),
        "peer_cert": str(peer_cert), "token": token, "vip": pair.vip, "slot": int(replica),
    }
    write(FAKEIP_CONFIG / "config.json", json.dumps(settings, indent=2).encode() + b"\n", 0o640, account.pw_gid)
    write(UNIT_DIR / FAKEIP_UNIT, private_path(source / FAKEIP_UNIT), 0o644)
    checked("systemctl", "daemon-reload")
    checked("systemctl", "enable", "--now", FAKEIP_UNIT)
    for _ in range(20):
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                client.settimeout(1)
                client.connect(mihomo.FAKEIP_SOCKET)
            return
        except OSError:
            time.sleep(0.15)
    raise ValueError("The Fake-IP registry did not start")


def activate_fakeip(token):
    cluster.validate_token(token)
    receipt = json.loads(private_path(RECEIPT))
    require(receipt["token"] == token and "fakeip_kernel" in receipt,
            "Fake-IP activation does not match the prepared HA installation")
    require(not exists(FAKEIP_BACKUP) and not exists(mihomo.FAKEIP_MARKER),
            "Managed Fake-IP activation is already present")
    checked("systemctl", "is-active", "--quiet", FAKEIP_UNIT)
    if receipt.get("adopt") is True:
        return activate_adopted_fakeip(receipt)
    gateway = mihomo._gateway_state()
    dns = gateway.get("dns") if gateway is not None else None
    require(isinstance(dns, dict) and dns.get("mode") == "fake-ip",
            "The current gateway does not use managed Fake-IP DNS")
    owner_path = mihomo.STATE_DIR / "installation.json"
    owner_raw = private_path(owner_path)
    owner = json.loads(owner_raw)
    subscriptions = mihomo._subscription_state()
    mihomo._validate_managed_installation(owner)
    mihomo._check_subscription_files(subscriptions)
    upstream = fakeip_kernel(mihomo.MANAGED_BINARY)
    patched = fakeip_kernel(FAKEIP_KERNEL)
    require(hashlib.sha256(patched).hexdigest() == receipt["fakeip_kernel"],
            "The staged Fake-IP kernel changed after verification")
    FAKEIP_BACKUP.mkdir(mode=0o700)
    write(FAKEIP_BACKUP / "mihomo", upstream, 0o600)
    write(FAKEIP_BACKUP / "installation.json", owner_raw, 0o600)
    owner["files"]["binary"] = receipt["fakeip_kernel"]
    write(FAKEIP_BACKUP / "ready", b"ready\n", 0o600)
    mihomo._write(mihomo.MANAGED_BINARY, patched, 0o755)
    mihomo._write(owner_path, mihomo._json_bytes(owner))
    require(mihomo._version(mihomo.MANAGED_BINARY) == mihomo.RELEASE,
            "The Fake-IP kernel does not match the pinned Mihomo version")
    write(mihomo.FAKEIP_MARKER, b"active\n", 0o600)
    for path, data in mihomo._subscription_files(subscriptions).items():
        mihomo._set_subscription_file(path, data)
    mihomo._reload_subscriptions(subscriptions)
    return {"activated": True}


def restore_fakeip(receipt):
    if receipt.get("adopt") is True:
        restore_adopted_fakeip()
    if exists(FAKEIP_BACKUP / "ready"):
        owner_path = mihomo.STATE_DIR / "installation.json"
        owner_raw = private_path(FAKEIP_BACKUP / "installation.json")
        owner = json.loads(owner_raw)
        expected = owner["files"]["binary"]
        patched = receipt["fakeip_kernel"]
        installed = mihomo._installed_hash(mihomo.MANAGED_BINARY)
        require(installed in {expected, patched}, "The Mihomo executable changed during Fake-IP setup")
        raw = fakeip_kernel(FAKEIP_BACKUP / "mihomo")
        require(hashlib.sha256(raw).hexdigest() == expected, "The Mihomo rollback copy has changed")
        current_owner = private_path(owner_path)
        owner["files"]["binary"] = patched
        require(current_owner in {owner_raw, mihomo._json_bytes(owner)},
                "The managed Mihomo receipt changed during Fake-IP setup")
        subscriptions = mihomo._subscription_state()
        if exists(mihomo.FAKEIP_MARKER):
            require(private_path(mihomo.FAKEIP_MARKER) == b"active\n", "The Fake-IP marker has changed")
            mihomo.FAKEIP_MARKER.unlink()
        if installed != expected:
            mihomo._write(mihomo.MANAGED_BINARY, raw, 0o755)
        if current_owner != owner_raw:
            mihomo._write(owner_path, owner_raw)
        for path, data in mihomo._subscription_files(subscriptions).items():
            mihomo._set_subscription_file(path, data)
        mihomo._reload_subscriptions(subscriptions)
    remove_service(FAKEIP_UNIT)
    if exists(FAKEIP_BROKER):
        require(hashlib.sha256(private_path(FAKEIP_BROKER, size=40 << 20)).hexdigest().encode("ascii")
                == private_path(FAKEIP_CONFIG / "broker.sha256"), "The installed Fake-IP broker changed")
        FAKEIP_BROKER.unlink()
    remove_dir(FAKEIP_CONFIG)
    remove_dir(FAKEIP_DB)
    if receipt["replica"] and (not receipt.get("adopt") or receipt.get("kernel_created")) and exists(FAKEIP_KERNEL):
        require(hashlib.sha256(fakeip_kernel(FAKEIP_KERNEL)).hexdigest() == receipt["fakeip_kernel"],
                "The staged kernel changed during Fake-IP setup")
        FAKEIP_KERNEL.unlink()


def reciprocal_access(public_key, peer, *, replace=False):
    try:
        account = pwd.getpwnam(RPC)
    except KeyError:
        checked("useradd", "--system", "--user-group", "--home-dir", str(RPC_HOME), "--shell", "/bin/sh", RPC)
        account = pwd.getpwnam(RPC)
    require(account.pw_uid != 0 and account.pw_dir == str(RPC_HOME) and account.pw_shell == "/bin/sh",
            "Unexpected reciprocal SSH account")
    if not exists(RPC_HOME):
        RPC_HOME.mkdir(mode=0o750)
        os.chown(RPC_HOME, 0, account.pw_gid)
        RPC_HOME.chmod(0o750)
    home_mode = RPC_HOME.lstat()
    require(stat.S_ISDIR(home_mode.st_mode) and home_mode.st_uid in {0, account.pw_uid}
            and not home_mode.st_mode & 0o022, "Unexpected reciprocal SSH home permissions")
    if not exists(RPC_AUTH.parent):
        RPC_AUTH.parent.mkdir(mode=0o750)
        os.chown(RPC_AUTH.parent, 0, account.pw_gid)
        RPC_AUTH.parent.chmod(0o750)
    ssh_mode = RPC_AUTH.parent.lstat()
    require(stat.S_ISDIR(ssh_mode.st_mode) and ssh_mode.st_uid in {0, account.pw_uid}
            and not ssh_mode.st_mode & 0o022, "Unexpected reciprocal SSH directory permissions")
    if exists(RPC_SUDO):
        require(private_path(RPC_SUDO) == RPC_RULE, "The existing restricted SSH policy cannot be changed")
    else:
        checked("visudo", "-cf", "-", data=RPC_RULE)
        write(RPC_SUDO, RPC_RULE, 0o440)
    auth = f'from="{peer}",restrict,command="/usr/bin/sudo -n /usr/local/sbin/nx-network-agent" {public_key}\n'
    if replace:
        write(RPC_AUTH, auth.encode("ascii"), 0o640, account.pw_gid, replace=True)
    else:
        write(RPC_AUTH, auth.encode("ascii"), 0o640, account.pw_gid)


def running_mihomo():
    fields = dict(line.split("=", 1) for line in checked(
        "systemctl", "show", "--property=LoadState,ActiveState,NeedDaemonReload,MainPID",
        "mihomo.service").decode().splitlines())
    pid = int(fields.get("MainPID") or 0)
    require(fields.get("LoadState") == "loaded" and fields.get("NeedDaemonReload") == "no"
            and fields.get("ActiveState") == "active" and pid > 1,
            "Mihomo must be active with a loaded systemd configuration")
    return Path(f"/proc/{pid}")


def snapshot_adoption(paths, *, fresh_replica=False):
    require(not exists(ADOPT_BACKUP), "A previous HA adoption backup requires review")
    ADOPT_BACKUP.mkdir(mode=0o700)
    rows = []
    try:
        for index, path in enumerate(sorted(set(paths))):
            row = {"path": str(path)}
            if exists(path):
                with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
                    info = os.fstat(stream.fileno())
                    require(stat.S_ISREG(info.st_mode) and not info.st_mode & 0o022
                            and 0 <= info.st_size <= 62 << 20, "Untrusted existing HA adoption file")
                    raw = stream.read((62 << 20) + 1)
                    require(len(raw) == info.st_size, "The existing HA adoption file changed while being read")
                name = str(index)
                write(ADOPT_BACKUP / name, raw, 0o600)
                row.update(name=name, mode=stat.S_IMODE(info.st_mode), gid=info.st_gid,
                           uid=info.st_uid, digest=hashlib.sha256(raw).hexdigest())
            rows.append(row)
        def status(action):
            return subprocess.run(("systemctl", action, "--quiet", BACKEND_UNIT), env=SAFE_ENV, check=False,
                                  stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10).returncode == 0
        receipt = {"active": status("is-active"), "enabled": status("is-enabled"),
                   "fresh_replica": fresh_replica, "files": rows}
        write(ADOPT_BACKUP / "files.json", json.dumps(receipt).encode(), 0o600)
    except (OSError, ValueError, subprocess.SubprocessError):
        shutil.rmtree(ADOPT_BACKUP)
        raise


def restore_adoption(*, replica):
    before = json.loads(private_path(ADOPT_BACKUP / "files.json"))
    # Load and validate every saved file before replacing any live state.
    saved = []
    for row in before["files"]:
        path = Path(row["path"])
        raw = None
        if "name" in row:
            backup = ADOPT_BACKUP / row["name"]
            raw = backup.read_bytes()
            require(hashlib.sha256(raw).hexdigest() == row["digest"], "The adoption rollback backup changed")
        saved.append((path, raw, row))
    for path, raw, row in saved:
        if raw is None:
            path.unlink(missing_ok=True)
        else:
            write(path, raw, row["mode"], row["gid"], row["uid"], replace=True)
    if before["fresh_replica"]:
        remove_dir(ADMIN_CONFIG)
        remove_dir(ADMIN_STATE)
    checked("systemctl", "daemon-reload")
    if replica:
        if before["enabled"]:
            checked("systemctl", "enable", BACKEND_UNIT)
        if before["active"]:
            checked("systemctl", "restart", BACKEND_UNIT)
    remove_dir(ADOPT_BACKUP)


def adopted_policy(pair, *, discover=False):
    if exists(HOST_POLICY):
        before = private_path(HOST_POLICY, size=64 << 10)
        policy = json.loads(before)
    elif discover:
        binary = (running_mihomo() / "exe").resolve(strict=True)
        require(binary in (Path("/usr/bin/mihomo"), mihomo.MANAGED_BINARY),
                "Adopted Mihomo needs a known binary path or an existing host policy")
        policy = adopt.policy_for(mihomo.MANAGED_CONFIG, Path("/etc/mihomo/controller-secret"),
                                  binary, wg0=pair.interface == "wg0")
    else:
        raise ValueError("The existing cluster needs an explicit local host policy")

    wg = policy.setdefault("wg", {})
    require(not wg.get("cluster_vip") or wg["cluster_vip"] == pair.vip,
            "The existing WireGuard policy references another VIP")
    require(not wg.get("interfaces") or pair.interface in wg["interfaces"],
            "The existing host policy does not authorize the selected WireGuard interface")
    wg.update(interfaces=[pair.interface], cluster_vip=pair.vip, allow_new_interfaces=False)
    wg["allow_gateway"] = False
    item = policy.get("mihomo")
    require(isinstance(item, dict) and item.get("allow_install") is not True and "controller" in item,
            "The existing Mihomo must have an authenticated host policy")
    item["allow_install"] = False
    policy["writes_enabled"], policy["write_scopes"] = True, ["wireguard", "mihomo"]
    policy["cluster"] = {"allow_adopt": True}
    policy["bootstrap"] = {"allow_setup": False}
    return policy


def adopt_mihomo_argv(policy):
    host = mihomo._Host(policy)
    require(not host.managed, "This migration requires independently managed Mihomo")
    config, _ = mihomo._read(host.config)
    dns = mihomo._yaml_object(config).get("dns") or {}
    require(dns.get("enable") is True and dns.get("enhanced-mode") == "fake-ip"
            and ipaddress.ip_network(dns["fake-ip-range"], strict=False) == ipaddress.ip_network("198.18.0.0/16"),
            "Existing Fake-IP must use the supported 198.18.0.0/16 pool")
    process = running_mihomo()
    argv = (process / "cmdline").read_bytes().decode("ascii").rstrip("\0").split("\0")
    binary = (process / "exe").resolve(strict=True)
    require(binary == host.binary and argv[0] == str(binary)
            and mihomo._version(binary) == mihomo.RELEASE, "Existing Mihomo must use the pinned version and real binary")
    supported = [["-d", str(host.home), "-f", str(host.config)], ["-f", str(host.config), "-d", str(host.home)]]
    if host.home / "config.yaml" == host.config:
        supported.append(["-d", str(host.home)])
    require(argv[1:] in supported and all(re.fullmatch(r"/[A-Za-z0-9_./-]+", str(p)) for p in
                                           (FAKEIP_KERNEL, host.home, host.config)),
            "Existing Mihomo uses unsupported systemd arguments")
    host.require_controller()
    response = mihomo._controller_request(host.controller, "GET", "/version")
    require(response.get("version") == mihomo.RELEASE, "Existing authenticated Mihomo API is unavailable")
    return host, argv[1:]


def activate_adopted_fakeip(receipt):
    require(not exists(ADOPT_FAKEIP_UNIT), "An existing Fake-IP systemd drop-in must be preserved")
    kernel = fakeip_kernel(FAKEIP_KERNEL)
    require(hashlib.sha256(kernel).hexdigest() == receipt["fakeip_kernel"],
            "The prepared Fake-IP kernel changed")
    rules = json.loads(private_path(HOST_POLICY, size=64 << 10))["mihomo"]
    host, argv = adopt_mihomo_argv(rules)
    mihomo._validate_config(FAKEIP_KERNEL, host.config, host.home)
    ADOPT_FAKEIP_UNIT.parent.mkdir(mode=0o755, exist_ok=True)
    parent = ADOPT_FAKEIP_UNIT.parent.lstat()
    require(stat.S_ISDIR(parent.st_mode) and parent.st_uid == 0 and not parent.st_mode & 0o022,
            "Unsafe Mihomo systemd drop-in directory")
    unit = ("[Unit]\nWants=" + FAKEIP_UNIT + "\nAfter=" + FAKEIP_UNIT + "\n\n[Service]\n"
            "Environment=NX_FAKEIP_SOCKET=" + mihomo.FAKEIP_SOCKET + "\n"
            "SupplementaryGroups=" + FAKEIP_GROUP + "\n"
            "ExecStart=\nExecStart=" + str(FAKEIP_KERNEL) + " " + " ".join(argv) + "\n").encode()
    FAKEIP_BACKUP.mkdir(mode=0o700)
    write(FAKEIP_BACKUP / "adopted-unit", unit, 0o600)
    write(ADOPT_FAKEIP_UNIT, unit, 0o644)
    try:
        checked("systemctl", "daemon-reload")
        checked("systemctl", "restart", "mihomo.service", timeout=45)
        for _ in range(20):
            try:
                process = running_mihomo()
                if (process / "exe").resolve(strict=True) == FAKEIP_KERNEL and (
                    mihomo._controller_request(host.controller, "GET", "/version").get("version") == mihomo.RELEASE
                ):
                    return {"activated": True}
            except (OSError, ValueError):
                pass
            time.sleep(0.25)
        raise ValueError("Mihomo did not confirm the signed Fake-IP kernel")
    except (OSError, ValueError):
        restore_adopted_fakeip()
        raise


def restore_adopted_fakeip():
    if exists(ADOPT_FAKEIP_UNIT):
        expected = private_path(FAKEIP_BACKUP / "adopted-unit")
        require(private_path(ADOPT_FAKEIP_UNIT) == expected,
                "The active Mihomo Fake-IP systemd configuration changed")
        ADOPT_FAKEIP_UNIT.unlink()
        checked("systemctl", "daemon-reload")
        checked("systemctl", "restart", "mihomo.service", timeout=45)


def install_primary(args, rules):
    pair, network, files = preflight(args)
    adopting = args.get("adopt") is True
    if adopting:
        require(rules.get("cluster", {}).get("allow_adopt") is True,
                "Use the root installer to authorize the existing cluster wizard")
    else:
        require(rules.get("cluster", {}).get("allow_create") is True and rules.get("writes_enabled") is True,
                "Primary policy does not permit HA setup")
        require(not exists(RPC_AUTH), "The primary already has a restricted SSH client")
    public_key = ssh_key(args["peer_public"])
    previous = private_path(HOST_POLICY, size=64 << 10)
    policy = adopted_policy(pair) if adopting else json.loads(previous)
    scope = policy.setdefault("wg", {})
    require(not scope.get("cluster_vip") or scope["cluster_vip"] == pair.vip,
            "The existing WireGuard policy references another VIP")
    scope["cluster_vip"] = pair.vip
    updated = json.dumps(policy, indent=2).encode() + b"\n"
    fakeip_token = args.get("fakeip_token")
    kernel_digest = None
    if fakeip_token:
        if adopting:
            adopt_mihomo_argv(policy["mihomo"])
        else:
            require(mihomo._supports_fakeip_ha(), "Managed Fake-IP migration requires the prepared standalone pool")
        kernel_digest = hashlib.sha256(fakeip_kernel(FAKEIP_KERNEL)).hexdigest()
    with tempfile.TemporaryDirectory(prefix="nx-ha-primary-") as raw:
        source = Path(raw)
        trusted_bundle(BUNDLE, source, fakeip=bool(fakeip_token))
        if adopting:
            snapshot_adoption((RPC_AUTH, RPC_SUDO, HOST_POLICY))
        begin(args, replica=False, public_key=public_key, policy=(previous, updated),
              kernel_digest=kernel_digest)
        reciprocal_access(public_key, pair.peer_address, replace=adopting)
        cluster.write_file(HOST_POLICY, updated, exclusive=False)
        configure_gateway(source, pair, network, files, args["port"], replica=False, allow_writes=adopting)
        if fakeip_token:
            configure_fakeip(source, pair, files, fakeip_token, replica=False)
    return {"installed": True}


def install_replica(source):
    info = source.lstat()
    require(source.parent == Path("/var/tmp") and re.fullmatch(r"nx-network-replica\.[A-Za-z0-9]+", source.name)
            and stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o077,
            "Invalid private HA staging directory")
    args = json.loads(private_path(source / "replica.json"))
    pair, network, files = preflight(args, replica=True)
    adopting = args.get("adopt") is True
    paths = (ADMIN_CONFIG, ADMIN_STATE, ADMIN_BINARY, UNIT_DIR / BACKEND_UNIT)
    existing = any(exists(p) for p in paths)
    previous_config = {}
    config_path = ADMIN_CONFIG / "controller.json"
    if existing:
        require(adopting and "standby_revision" in args, "An existing network admin installation cannot be overwritten")
        previous_raw = private_path(config_path, size=64 << 10)
        previous_config = json.loads(previous_raw)
        leaf = private_path(Path(previous_config["tls_cert"]))
        require(hashlib.sha256(previous_raw + leaf).hexdigest() == args["standby_revision"]
                and leaf == files["standby_leaf"] and previous_config["listen"] == f'{pair.address}:{args["port"]}'
                and previous_config["state_dir"] == str(ADMIN_STATE), "Existing reserve settings changed since preview")
        private_path(Path(previous_config["tls_key"]))
    else:
        require("standby_revision" not in args, "The advertised reserve controller is absent")
    require(USER.fullmatch(text(args["username"], 32)) and PIN.fullmatch(text(args["password_hash"], 64)),
            "Invalid replica administrator identity")
    require(ID.fullmatch(text(args["primary_id"], 32)) and args["primary_id"] != "standby",
            "Invalid primary inventory ID")
    text(args["primary_label"], 96)
    text(args["standby_label"], 96)
    port = number(args["primary_ssh_port"])
    primary_host_key = ssh_key(args["primary_host_key"])
    private_peer = pem(args["peer_key"], "OPENSSH PRIVATE KEY")
    private_backend = None if existing else pem(args["standby_key"], "PRIVATE KEY")
    binary = private_path(source / "nx-network-admin", size=40 << 20)
    require(isinstance(args["binary_digest"], str) and HEX.fullmatch(args["binary_digest"])
            and hashlib.sha256(binary).hexdigest() == args["binary_digest"], "Replica executable checksum mismatch")
    fakeip_token = args.get("fakeip_token")
    kernel, kernel_created = None, False
    policy, primary_public = None, None
    if adopting:
        primary_public = ssh_key(args["primary_public"])
        policy = adopted_policy(pair, discover=True)
    if fakeip_token:
        if adopting:
            adopt_mihomo_argv(policy["mihomo"])
        else:
            require(mihomo._supports_fakeip_ha() and not exists(FAKEIP_KERNEL),
                    "The standby is not prepared for managed Fake-IP migration")
        kernel = fakeip_kernel(source / "mihomo-ha")
        require(isinstance(args["mihomo_digest"], str) and HEX.fullmatch(args["mihomo_digest"])
                and hashlib.sha256(kernel).hexdigest() == args["mihomo_digest"],
                "Replica Fake-IP kernel checksum mismatch")
        if adopting and exists(FAKEIP_KERNEL):
            require(fakeip_kernel(FAKEIP_KERNEL) == kernel, "The standby has a different staged Fake-IP kernel")
        else:
            kernel_created = True
    peer = ADMIN_STATE / "ha-peer.key"
    pins = ADMIN_STATE / "ha-peer.known_hosts"
    with tempfile.TemporaryDirectory(prefix="nx-ha-replica-") as raw:
        package = Path(raw)
        trusted_bundle(source / "bundle.tar.gz", package, replica=True, fakeip=bool(fakeip_token))
        if adopting:
            backups = [RPC_AUTH, RPC_SUDO, HOST_POLICY, config_path, ADMIN_BINARY, UNIT_DIR / BACKEND_UNIT, BUNDLE,
                       peer, pins, Path("/etc/sudoers.d") / ADMIN, Path("/usr/local/sbin/nx-network-agent")]
            backups.extend(Path("/usr/local/lib/nx-network-agent") / item.name for item in (package / "host").glob("*.py"))
            snapshot_adoption(backups, fresh_replica=not existing)
        begin(args, replica=True, kernel_digest=args.get("mihomo_digest"), kernel_created=kernel_created)
        if kernel_created or adopting:
            FAKEIP_KERNEL.parent.mkdir(mode=0o755, exist_ok=True)
            parent = FAKEIP_KERNEL.parent.lstat()
            require(stat.S_ISDIR(parent.st_mode) and parent.st_uid == 0 and not parent.st_mode & 0o022,
                    "Unsafe standby package directory")
            FAKEIP_KERNEL.parent.chmod(0o755)
        if kernel_created:
            write(FAKEIP_KERNEL, kernel, 0o755 if adopting else 0o644)
        checked("/bin/sh", str(package / "install-host.sh"), "--mode", "local", timeout=75)
        if adopting:
            reciprocal_access(primary_public, pair.peer_address, replace=True)
            write(HOST_POLICY, json.dumps(policy, indent=2).encode() + b"\n", 0o600, replace=True)
            write(BUNDLE, private_path(source / "bundle.tar.gz", size=2 << 20), 0o644, replace=True)
        account = pwd.getpwnam(ADMIN)
        require(account.pw_uid != 0 and account.pw_dir == str(ADMIN_STATE), "Unexpected replica service identity")
        ADMIN_CONFIG.mkdir(mode=0o750, exist_ok=existing)
        os.chown(ADMIN_CONFIG, 0, account.pw_gid)
        os.chmod(ADMIN_CONFIG, 0o750)
        ADMIN_STATE.mkdir(mode=0o700, exist_ok=True)
        os.chown(ADMIN_STATE, account.pw_uid, account.pw_gid)
        os.chmod(ADMIN_STATE, 0o700)
        known = pair.peer_address if port == 22 else f"[{pair.peer_address}]:{port}"
        require(not exists(peer) and not exists(pins), "An existing HA identity must be preserved")
        write(peer, private_peer, 0o600, account.pw_gid, account.pw_uid)
        write(pins, f"{known} {primary_host_key}\n".encode("ascii"), 0o600, account.pw_gid, account.pw_uid)
        if existing:
            backend_leaf = Path(previous_config["tls_cert"])
            backend_key = Path(previous_config["tls_key"])
        else:
            backend_leaf, backend_key = ADMIN_CONFIG / "tls.crt", ADMIN_CONFIG / "tls.key"
            write(backend_leaf, files["standby_leaf"], 0o640, account.pw_gid)
            write(backend_key, private_backend, 0o640, account.pw_gid)
        config = {
            **previous_config, "listen": f'{pair.address}:{args["port"]}',
            "tls_cert": str(backend_leaf), "tls_key": str(backend_key),
            "username": args["username"], "password_hash": args["password_hash"],
            "state_dir": str(ADMIN_STATE), "read_only": not adopting,
            "hosts": [
                {"id": args["primary_id"], "label": args["primary_label"], "kind": "apu",
                 "transport": "ssh", "address": pair.peer_address, "port": port,
                 "user": RPC, "key_file": str(peer), "known_hosts": str(pins)},
                {"id": "standby", "label": args["standby_label"], "kind": "apu", "transport": "local"},
            ],
            "cluster": {"hosts": [args["primary_id"], "standby"], "interface": pair.interface, "vip": pair.vip},
        }
        if adopting:
            config["vip_write_address"] = f'{pair.vip}:{args["port"]}'
        write(config_path, json.dumps(config, indent=2).encode() + b"\n", 0o640, account.pw_gid, replace=existing)
        write(ADMIN_BINARY, binary, 0o755, replace=existing)
        write(UNIT_DIR / BACKEND_UNIT, private_path(package / BACKEND_UNIT), 0o644, replace=existing)
        checked("systemctl", "daemon-reload")
        checked("systemctl", "enable", BACKEND_UNIT)
        checked("systemctl", "restart", BACKEND_UNIT)
        configure_gateway(package, pair, network, files, args["port"], replica=True, allow_writes=adopting)
        if fakeip_token:
            configure_fakeip(package, pair, files, fakeip_token, replica=True)


def verify_primary_peer():
    config = json.loads(private_path(ADMIN_CONFIG / "controller.json"))
    peer, = [entry for entry in config["hosts"] if entry.get("transport") == "ssh"]
    private = ADMIN_STATE / "ha-peer.key"
    pins = ADMIN_STATE / "ha-peer.known_hosts"
    address = str(ipaddress.IPv4Address(peer["address"]))
    require(peer["user"] == RPC and peer["key_file"] == str(private)
            and peer["known_hosts"] == str(pins), "Unexpected saved replica SSH identity")
    request = json.dumps({"version": 1, "op": "wg.inventory", "args": {}}).encode()
    raw = checked("runuser", "-u", ADMIN, "--", "/usr/bin/ssh", "-F", "/dev/null", "-T",
                  "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=yes",
                  "-o", "GlobalKnownHostsFile=/dev/null", "-o", "UserKnownHostsFile=" + str(pins),
                  "-o", "PasswordAuthentication=no", "-o", "ClearAllForwardings=yes", "-o", "ConnectTimeout=6",
                  "-i", str(private), "-p", str(number(peer["port"])), "--", f"{RPC}@{address}",
                  "nx-network-agent-v1", data=request, timeout=15)
    reply = json.loads(raw)
    require(reply.get("ok") is True and any(
        item.get("name") == config["cluster"]["interface"] for item in reply["result"]["interfaces"]
    ), "The reserve could not read the primary WireGuard interface")


def remove_service(unit):
    path = UNIT_DIR / unit
    if exists(path):
        private_path(path)
        checked("systemctl", "disable", "--now", unit, timeout=35)
        path.unlink()


def remove_dir(directory):
    if exists(directory):
        require(stat.S_ISDIR(directory.lstat().st_mode), "Unexpected HA rollback path")
        shutil.rmtree(directory)


def rollback(token):
    cluster.validate_token(token)
    if not exists(RECEIPT):
        return {"rolled_back": True}
    state = json.loads(private_path(RECEIPT))
    require(state.get("token") == token, "HA installation receipt does not match")
    if "fakeip_kernel" in state:
        restore_fakeip(state)
    remove_service(VIP_UNIT)
    remove_dir(VIP_CONFIG)
    if state.get("adopt") is True:
        if state["replica"] and exists(UNIT_DIR / BACKEND_UNIT):
            checked("systemctl", "disable", "--now", BACKEND_UNIT, timeout=35)
        restore_adoption(replica=state["replica"])
    elif state["replica"]:
        remove_service(BACKEND_UNIT)
        ADMIN_BINARY.unlink(missing_ok=True)
        remove_dir(ADMIN_CONFIG)
        remove_dir(ADMIN_STATE)
    else:
        if exists(RPC_AUTH):
            # Preserve a replacement made manually while a rollback was pending.
            require(private_path(RPC_AUTH).decode("ascii").rstrip().endswith(" " + state["public_key"]),
                    "The reciprocal SSH key changed after HA installation")
            RPC_AUTH.unlink()
        previous = base64.b64decode(state["policy_before"], validate=True)
        current = private_path(HOST_POLICY, size=64 << 10)
        require(current == previous or hashlib.sha256(current).hexdigest() == state["policy_after"],
                "The active host policy changed after HA installation")
        if current != previous:
            cluster.write_file(HOST_POLICY, previous, exclusive=False)
    checked("systemctl", "daemon-reload")
    RECEIPT.unlink()
    return {"rolled_back": True}


def handle(op, args, rules, *, local):
    if op == "cluster.ha.rollback":
        require(set(args) == {"token"}, "Invalid HA rollback arguments")
        return rollback(args["token"])
    if op == "cluster.ha.install" and local:
        return install_primary(args, rules)
    if op == "cluster.ha.activate":
        require(set(args) == {"token"}, "Invalid Fake-IP activation arguments")
        return activate_fakeip(args["token"])
    raise ValueError("HA configuration is available on the local primary only")


if __name__ == "__main__":
    try:
        require(os.geteuid() == 0 and len(sys.argv) in (2, 3), "HA replica installer requires root")
        os.umask(0o077)
        if len(sys.argv) == 3:
            require(sys.argv[1] == "--rollback", "Unknown HA operation")
            rollback(sys.argv[2])
        elif sys.argv[1] == "--verify-peer":
            verify_primary_peer()
        else:
            source = Path(sys.argv[1])
            try:
                install_replica(source)
            except (ValueError, OSError, KeyError, tarfile.TarError):
                prior = json.loads(private_path(source / "replica.json"))
                installation = json.loads(private_path(RECEIPT)) if exists(RECEIPT) else {}
                if (prior.get("adopt") is True and installation.get("replica") is True
                        and installation.get("token") == prior.get("token")):
                    rollback(prior["token"])
                raise
    except (ValueError, OSError, KeyError, tarfile.TarError):
        raise SystemExit("Could not configure the admin replica") from None
