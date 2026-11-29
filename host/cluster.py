"""Host-local inspection and staged Keepalived provisioning for one IPv4 LAN pair."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from dataclasses import dataclass


DEFAULT_CONFIG = Path("/etc/keepalived/keepalived.conf")
MANAGED_CONFIG = Path("/etc/nx-network-agent/keepalived.conf")
STATE = Path("/var/lib/nx-network-agent/cluster.json")
WG_STATE = Path("/var/lib/nx-network-agent/wireguard")
WG_CONFIG = Path("/etc/wireguard")
MANAGED_UNIT = "nx-network-vrrp.service"
UNIT_FILE = Path("/etc/systemd/system") / MANAGED_UNIT
KEEPALIVED = "/usr/sbin/keepalived"
SAFE_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}
INTERFACE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,14}")
TOKEN = re.compile(r"[0-9a-f]{32}")
MAX_CONFIG = 262144


class ClusterError(ValueError):
    """An error safe to show to the cluster operator."""


@dataclass(frozen=True)
class Pair:
    interface: str
    vip: str
    address: str
    peer_address: str

    @classmethod
    def parse(cls, args):
        interface = args["interface"]
        if not isinstance(interface, str) or not INTERFACE.fullmatch(interface):
            raise ClusterError("Invalid WireGuard interface name")
        addresses = []
        for name in ("vip", "address", "peer_address"):
            address = args[name]
            if not isinstance(address, str) or len(address) > 15:
                raise ClusterError("Expected distinct IPv4 addresses without a port or prefix")
            try:
                parsed = ipaddress.IPv4Address(address)
            except ipaddress.AddressValueError:
                raise ClusterError("Expected distinct IPv4 addresses without a port or prefix") from None
            if (parsed.is_loopback or parsed.is_link_local or parsed.is_multicast or parsed.is_reserved
                    or parsed.packed[0] == 0):
                raise ClusterError("Use unicast LAN IPv4 addresses")
            addresses.append(str(parsed))
        if len(set(addresses)) != 3:
            raise ClusterError("Use distinct addresses for both hosts and the VIP")
        return cls(interface, *addresses)


def run(*argv, ok=(0,), timeout=12):
    try:
        result = subprocess.run(argv, check=False, capture_output=True, text=True,
                                env=SAFE_ENV, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired):
        raise ClusterError(f"{Path(argv[0]).name} is unavailable or did not respond") from None
    if result.returncode not in ok:
        raise ClusterError(f"{Path(argv[0]).name} failed")
    return result


def digest(value):
    return hashlib.sha256(value).hexdigest()


def data_digest(value):
    return digest(json.dumps(value, sort_keys=True, separators=(",", ":")).encode())


def read_file(path, *, private=False):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    except OSError:
        raise ClusterError("A cluster configuration path could not be opened safely") from None
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & (0o077 if private else 0o022):
            raise ClusterError("A cluster configuration path has unexpected owner, type or permissions")
        raw = stream.read(MAX_CONFIG + 1)
    if len(raw) > MAX_CONFIG:
        raise ClusterError("A cluster configuration file is too large")
    return raw


def exists(path):
    try:
        path.lstat()
    except FileNotFoundError:
        return False
    return True


def write_file(path, data, *, exclusive=True):
    fd, name = tempfile.mkstemp(prefix=".nx-vrrp-", dir=path.parent)
    temp = Path(name)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        if exclusive:
            os.link(temp, path, follow_symlinks=False)
        else:
            os.replace(temp, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        temp.unlink(missing_ok=True)


def active(unit):
    return run("systemctl", "is-active", "--quiet", unit, ok=(0, 3, 4)).returncode == 0


def address_facts(pair):
    links = json.loads(run("ip", "-j", "address", "show").stdout)
    matches = []
    owners = []
    tunnel = []
    tunnel_exists = False
    for link in links:
        name = link["ifname"]
        tunnel_exists |= name == pair.interface
        for entry in link.get("addr_info", []):
            address, prefix = entry.get("local"), entry.get("prefixlen")
            if entry.get("family") == "inet":
                if address == pair.address:
                    matches.append((link, ipaddress.IPv4Interface(f"{address}/{prefix}").network))
                if address == pair.vip:
                    owners.append(name)
            if name == pair.interface and entry.get("family") in ("inet", "inet6"):
                candidate = ipaddress.ip_interface(f"{address}/{prefix}")
                if not candidate.ip.is_link_local:
                    tunnel.append(str(candidate))
    if len(matches) != 1:
        raise ClusterError("The node's real IPv4 address is not uniquely configured")
    link, network = matches[0]
    name = link["ifname"]
    if (not INTERFACE.fullmatch(name) or link.get("link_type") != "ether" or "UP" not in link.get("flags", [])
            or name == pair.interface
            or any(ipaddress.IPv4Address(address) not in network
                   or ipaddress.IPv4Address(address) in (network.network_address, network.broadcast_address)
                   for address in (pair.address, pair.peer_address, pair.vip))):
        raise ClusterError("Both hosts and the VIP must be on the same active Ethernet IPv4 subnet")
    route = json.loads(run("ip", "-j", "-4", "route", "get", pair.peer_address, "from", pair.address).stdout)
    if len(route) != 1 or route[0].get("dev") != name or route[0].get("gateway"):
        raise ClusterError("The peer is not directly reachable over the selected LAN interface")
    if len(owners) > 1 or (owners and owners != [name]):
        raise ClusterError("The VIP is configured on an unexpected interface")
    return name, bool(owners), sorted(set(tunnel)), tunnel_exists


def wg_facts(interface):
    if not shutil.which("wg", path=SAFE_ENV["PATH"]):
        return "", 0, ""
    fields = run("wg", "show", "interfaces").stdout.split()
    if interface not in fields:
        return "", 0, ""
    # WireGuard dump contains key material. Project only public identity and a
    # comparison digest; never place the dump or any secret in a response.
    rows = [line.split("\t") for line in run("wg", "show", interface, "dump").stdout.rstrip("\n").splitlines()]
    if not rows or len(rows[0]) != 4 or any(len(row) != 8 for row in rows[1:]):
        raise ClusterError("Unexpected WireGuard runtime response")
    _, public_key, port, _ = rows[0]
    marker = [(row[0], row[1], sorted(row[3].split(","))) for row in rows[1:]]
    return ("" if public_key == "(none)" else public_key), int(port), data_digest(sorted(marker))


def configured_vip(raw, vip):
    if raw is None:
        return False
    # Ignore comments and all addresses outside virtual_ipaddress blocks. An
    # included or script-managed address must be reviewed outside this wizard.
    config = "\n".join(re.split(r"[#!]", line, maxsplit=1)[0] for line in raw.decode().splitlines())
    field = re.compile(r"^\s*" + re.escape(vip) + r"(?:/[0-9]{1,2})?(?=\s|$)", re.MULTILINE)
    return any(field.search(block) is not None for block in re.findall(
        r"\bvirtual_ipaddress(?:_excluded)?\s*\{([^{}]*)\}", config))


def owns_wireguard(interface, public_key):
    if not interface.startswith("wg-nx") or not public_key or not exists(WG_STATE):
        return False
    info = WG_STATE.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o700:
        raise ClusterError("The WireGuard operation journal is not root-only")
    for directory in WG_STATE.iterdir():
        if not TOKEN.fullmatch(directory.name):
            continue
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o700:
            raise ClusterError("The WireGuard operation journal is not root-only")
        raw = read_file(directory / "state.json", private=True)
        row = json.loads(raw) if raw is not None else {}
        if (row.get("kind"), row.get("status"), row.get("interface"), row.get("public_key")) == (
                "interface", "committed", interface, public_key):
            return True
    return False


def inspect(pair, writable):
    lan, owned, addresses, tunnel_exists = address_facts(pair)
    public_key, port, peers = wg_facts(pair.interface)
    stock_active = active("keepalived.service")
    managed_active = active(MANAGED_UNIT)
    stock = read_file(DEFAULT_CONFIG)
    managed = read_file(MANAGED_CONFIG, private=True)
    available = (writable and not owned and not stock_active and not managed_active
                 and stock is None and managed is None and not exists(UNIT_FILE) and not exists(STATE))
    value = {
        "vip_present": owned,
        "vip_configured": configured_vip(stock, pair.vip) or configured_vip(managed, pair.vip),
        "vip_iface": lan,
        "wg_public_key": public_key,
        "wg_listen_port": port,
        "wg_peers_digest": peers,
        "wg_addresses": addresses,
        "keepalived_active": stock_active or managed_active,
        "supports_create": bool(available and public_key and port and addresses),
        "supports_wg_clone": bool(available and addresses and owns_wireguard(pair.interface, public_key)),
        "supports_wg_import": bool(available and pair.interface.startswith("wg-nx") and not tunnel_exists
                                   and not exists(WG_CONFIG / f"{pair.interface}.conf")),
    }
    value["revision"] = data_digest({
        "pair": pair.__dict__, "visible": value, "stock": digest(stock) if stock is not None else None,
        "managed": digest(managed) if managed is not None else None,
    })
    return value


def render(pair, lan, primary, vrid):
    return f"""global_defs {{
    dynamic_interfaces
}}
vrrp_instance NX_VIP {{
    state BACKUP
    interface {lan}
    virtual_router_id {vrid}
    priority {150 if primary else 100}
    advert_int 1
    unicast_src_ip {pair.address}
    unicast_peer {{
        {pair.peer_address}
    }}
    check_unicast_src
    unicast_ttl 255
    track_interface {{
        {pair.interface}
    }}
    virtual_ipaddress {{
        {pair.vip}/32 dev {lan}
    }}
}}
""".encode()


def systemd_unit(pair):
    return f"""[Unit]
Description=NX Network Admin managed IPv4 VIP
After=network-online.target wg-quick@{pair.interface}.service
Wants=network-online.target

[Service]
Type=simple
ExecStartPre={KEEPALIVED} --config-test --use-file={MANAGED_CONFIG}
ExecStart={KEEPALIVED} --dont-fork --vrrp --use-file={MANAGED_CONFIG} --pid=/run/nx-network-vrrp.pid --vrrp_pid=/run/nx-network-vrrp-child.pid
Restart=on-failure
RestartSec=2

[Install]
WantedBy=multi-user.target
""".encode()


def apply(args, writable):
    pair = Pair.parse(args)
    primary, vrid = args["primary"], args["vrid"]
    if type(primary) is not bool or type(vrid) is not int or not 1 <= vrid <= 255:
        raise ClusterError("Select a valid node role and a VRRP group from 1 to 255")
    token = args["token"]
    validate_token(token)
    observed = inspect(pair, writable)
    if observed["revision"] != args["revision"]:
        raise ClusterError("Cluster preflight changed; check the two nodes again")
    if not observed["supports_create"]:
        raise ClusterError("The local node is not ready to create a new VIP")
    lan = observed["vip_iface"]
    probe = run("arping", "-D", "-q", "-I", lan, "-c", "2", "-w", "3", pair.vip, ok=(0, 1))
    if probe.returncode:
        raise ClusterError("The VIP is already in use or LAN duplicate-address detection failed")
    conf, unit = render(pair, lan, primary, vrid), systemd_unit(pair)
    state = {
        "token": token, "pair": pair.__dict__, "lan": lan, "primary": primary,
        "conf": digest(conf), "unit": digest(unit),
        "tunnel": [observed["wg_public_key"], observed["wg_listen_port"], observed["wg_peers_digest"],
                   observed["wg_addresses"]],
    }
    written = []
    try:
        write_file(STATE, json.dumps(state).encode())
        written.append(STATE)
        write_file(MANAGED_CONFIG, conf)
        written.append(MANAGED_CONFIG)
        run(KEEPALIVED, "--config-test", "--use-file=" + str(MANAGED_CONFIG))
        write_file(UNIT_FILE, unit)
        written.append(UNIT_FILE)
    except (ClusterError, OSError):
        for path in reversed(written):
            path.unlink(missing_ok=True)
        raise ClusterError("Could not stage a validated Keepalived configuration") from None
    return {"token": token}


def validate_token(token):
    if not isinstance(token, str) or not TOKEN.fullmatch(token):
        raise ClusterError("Invalid cluster receipt")


def load_state(token, *, partial=False):
    validate_token(token)
    raw = read_file(STATE, private=True)
    if raw is None:
        if partial and not exists(MANAGED_CONFIG) and not exists(UNIT_FILE):
            return None
        raise ClusterError("The cluster receipt is unavailable")
    state = json.loads(raw)
    if token != state["token"]:
        raise ClusterError("The cluster receipt does not match the staged configuration")
    for path, key in ((MANAGED_CONFIG, "conf"), (UNIT_FILE, "unit")):
        content = read_file(path, private=True)
        if (content is None and not partial) or (content is not None and digest(content) != state[key]):
            raise ClusterError("Managed cluster files changed outside the wizard")
    return state


def activate(token):
    state = load_state(token)
    pair = Pair.parse(state["pair"])
    if active("keepalived.service") or exists(DEFAULT_CONFIG):
        raise ClusterError("Another Keepalived configuration appeared after staging")
    lan, owns_vip, addresses, _ = address_facts(pair)
    if lan != state["lan"] or [*wg_facts(pair.interface), addresses] != state["tunnel"]:
        raise ClusterError("The local network configuration changed after staging")
    if not active(MANAGED_UNIT):
        if owns_vip:
            raise ClusterError("The VIP appeared locally outside the wizard after staging")
        if state["primary"] and run("arping", "-D", "-q", "-I", lan, "-c", "2", "-w", "3",
                                    pair.vip, ok=(0, 1)).returncode:
            raise ClusterError("The VIP appeared on the LAN after staging")
    run("systemctl", "daemon-reload")
    run("systemctl", "enable", "--now", MANAGED_UNIT)
    if not active(MANAGED_UNIT):
        raise ClusterError("The managed Keepalived service did not stay active")
    return {"active": True}


def rollback(token):
    state = load_state(token, partial=True)
    if state is None:
        return {"rolled_back": True}
    pair = Pair.parse(state["pair"])
    if exists(UNIT_FILE):
        run("systemctl", "daemon-reload")
        run("systemctl", "disable", "--now", MANAGED_UNIT)
        if active(MANAGED_UNIT) or address_facts(pair)[1]:
            raise ClusterError("Could not confirm release of the managed VIP")
    UNIT_FILE.unlink(missing_ok=True)
    MANAGED_CONFIG.unlink(missing_ok=True)
    STATE.unlink()
    run("systemctl", "daemon-reload")
    return {"rolled_back": True}


def handle(op, args, *, writable=False):
    if op == "cluster.inspect":
        return inspect(Pair.parse(args), writable)
    if op == "cluster.apply":
        return apply(args, writable)
    if op == "cluster.activate":
        return activate(args["token"])
    if op == "cluster.rollback":
        return rollback(args["token"])
    raise ClusterError("Unknown cluster operation")


if __name__ == "__main__":
    try:
        if os.geteuid() != 0 or len(sys.argv) != 5:
            raise ClusterError("Cluster preflight requires root and the four topology fields")
        fields = dict(zip(("interface", "vip", "address", "peer_address"), sys.argv[1:]))
        print(json.dumps(handle("cluster.inspect", fields, writable=True)))
    except (ClusterError, OSError, UnicodeError, KeyError):
        raise SystemExit("Cluster preflight could not verify the LAN and WireGuard configuration") from None
