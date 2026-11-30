"""Allowlisted root-local WireGuard inventory and reversible configuration changes."""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import stat
import subprocess
import tempfile
from dataclasses import dataclass, field


CONFIG_DIR = Path("/etc/wireguard")
STATE_DIR = Path("/var/lib/nx-network-agent/wireguard")
MANAGED_PREFIX = "wg-nx"
INTERFACE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,14}")
PEER_NAME = re.compile(r"[^\W_][\w. @-]{0,63}")
TOKEN = re.compile(r"[0-9a-f]{32}")
REVISION = re.compile(r"[0-9a-f]{64}")


class WireGuardError(ValueError):
    """A message safe to return over the agent protocol."""


class WireGuardRecoveryError(WireGuardError):
    uncertain = True

    def __init__(self, token):
        super().__init__("WireGuard change failed and rollback needs attention")
        self.recovery_token = token


def _require_root():
    if os.geteuid() != 0:
        raise WireGuardError("WireGuard operations require the root host agent")


def _run(*args, input_data=None):
    try:
        result = subprocess.run(
            args, input=input_data, capture_output=True, text=True, timeout=25,
            env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"},
        )
    except (OSError, subprocess.TimeoutExpired):
        raise WireGuardError(f"{args[0]} command failed") from None
    if result.returncode:
        raise WireGuardError(f"{args[0]} command failed")
    return result.stdout.strip()


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _digest(value):
    return _sha(json.dumps(value, sort_keys=True, separators=(",", ":")).encode())


def _mode(info):
    return stat.S_IMODE(info.st_mode)


def _read_file(path, *, private=False):
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid():
            raise WireGuardError("Unexpected owner or file type for WireGuard state")
        if private and _mode(info) != 0o600:
            raise WireGuardError("WireGuard configuration and backups must have mode 0600")
        return source.read()


def _sync_dir(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _write_file(path, data, *, exclusive=False):
    descriptor, filename = tempfile.mkstemp(prefix=".nx-wg-", dir=path.parent)
    temporary = Path(filename)
    try:
        with os.fdopen(descriptor, "wb") as output:
            os.fchmod(output.fileno(), 0o600)
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        if exclusive:
            os.link(temporary, path, follow_symlinks=False)
            temporary.unlink()
        else:
            os.replace(temporary, path)
        _sync_dir(path.parent)
    finally:
        temporary.unlink(missing_ok=True)


def _key(value):
    if not isinstance(value, str) or len(value) != 44:
        raise WireGuardError("Invalid WireGuard key")
    try:
        decoded = base64.b64decode(value, validate=True)
    except ValueError:
        raise WireGuardError("Invalid WireGuard key") from None
    if len(decoded) != 32 or decoded == bytes(32) or base64.b64encode(decoded).decode() != value:
        raise WireGuardError("Invalid WireGuard key")
    return value


def _network(value):
    if "%" in value or "/" not in value:
        raise WireGuardError("Each AllowedIPs entry must be an IPv4 or IPv6 CIDR")
    try:
        return ipaddress.ip_network(value, strict=True)
    except ValueError:
        raise WireGuardError("Invalid network CIDR or nonzero host bits") from None


def _address(value):
    if "%" in value or "/" not in value:
        raise WireGuardError("Each address must be an IPv4 or IPv6 CIDR")
    try:
        return ipaddress.ip_interface(value)
    except ValueError:
        raise WireGuardError("Invalid address CIDR") from None


def _values(value):
    return [item for item in re.split(r"[\s,]+", value) if item and item != "(none)"]


def _sorted_networks(networks):
    return tuple(sorted({str(network) for network in networks}))


def _overlap(network, other):
    return network.version == other.version and network.overlaps(other)


def _inside(network, other):
    return network.version == other.version and network.subnet_of(other)


def _no_internal_overlap(networks):
    for index, network in enumerate(networks):
        if any(_overlap(network, other) for other in networks[:index]):
            raise WireGuardError("Requested CIDRs overlap")


def _requested_cidrs(values, parse):
    if not isinstance(values, list) or not 1 <= len(values) <= 32:
        raise WireGuardError("Provide between 1 and 32 CIDRs")
    if any(not isinstance(value, str) or len(value) > 64 for value in values):
        raise WireGuardError("Invalid CIDR")
    return [parse(value) for value in values]


@dataclass
class Config:
    data: bytes
    addresses: set[str] = field(default_factory=set)
    peers: dict[str, tuple] = field(default_factory=dict)
    names: dict[str, str] = field(default_factory=dict)
    port: int = 0
    private_key: str = field(default="", repr=False)
    save_config: bool = False
    has_interface: bool = False


def _read_config(path, *, private=False):
    config = Config(_read_file(path, private=private))
    section = ""
    entries = {}
    label = ""

    def complete_peer():
        if section != "peer":
            return
        public_key = _key(entries.get("publickey"))
        if public_key in config.peers:
            raise WireGuardError("Repeated peer public key in WireGuard configuration")
        config.peers[public_key] = _sorted_networks(
            ipaddress.ip_network(value, strict=False) for value in _values(entries.get("allowedips", ""))
        )
        config.names[public_key] = label

    for raw_line in config.data.decode().splitlines():
        text, marker, comment = raw_line.partition("#")
        text = text.strip()
        if not text and marker:
            if comment.strip().lower().startswith("peer:"):
                name = comment.strip()[len("peer:"):].strip()
                # Names belong to the next peer section, never arbitrary config comments.
                entries["next_label"] = name if PEER_NAME.fullmatch(name) else ""
            continue
        if text.startswith("[") and text.endswith("]"):
            complete_peer()
            section = text[1:-1].lower()
            label = entries.get("next_label", "") if section == "peer" else ""
            entries = {}
            config.has_interface |= section == "interface"
            continue
        key, separator, value = text.partition("=")
        if not separator:
            continue
        key, value = key.strip().lower(), value.strip()
        if section == "interface":
            if key == "address":
                config.addresses.update(str(ipaddress.ip_interface(item)) for item in _values(value))
            elif key == "listenport":
                config.port = int(value) if value.isascii() and value.isdigit() else socket.getservbyname(value, "udp")
                if not 0 <= config.port <= 65535:
                    raise WireGuardError("Invalid WireGuard configuration")
            elif key == "privatekey":
                config.private_key = _key(value)
            elif key == "saveconfig":
                config.save_config |= value.lower() != "false"
        elif section == "peer":
            if key == "publickey":
                entries[key] = value
            elif key == "allowedips":
                entries[key] = entries.get(key, "") + "," + value
    complete_peer()
    return config


def _check_config_dir():
    try:
        info = CONFIG_DIR.lstat()
    except FileNotFoundError:
        return False
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or _mode(info) & 0o022:
        raise WireGuardError("WireGuard configuration directory ownership or mode is invalid")
    return True


def _configs(scope=None):
    if not _check_config_dir():
        return {}
    return {
        path.stem: _read_config(path)
        for path in CONFIG_DIR.glob("*.conf")
        if re.fullmatch(r"[A-Za-z0-9_=+.-]{1,15}", path.stem)
        and (scope is None or path.stem in scope or path.stem.startswith(MANAGED_PREFIX))
    }


@dataclass
class Runtime:
    public_key: str = ""
    port: int = 0
    peers: dict[str, tuple] = field(default_factory=dict)
    handshakes: dict[str, int] = field(default_factory=dict)
    transfer: dict[str, tuple] = field(default_factory=dict)


def _wg_rows(field_name, columns):
    for line in _run("wg", "show", "all", field_name).splitlines():
        row = line.split("\t")
        if len(row) != columns:
            raise WireGuardError("Unexpected WireGuard runtime response")
        yield row


def _runtime(*, counters=False):
    result = {}
    for name, key in _wg_rows("public-key", 2):
        result[name] = Runtime(public_key="" if key == "(none)" else _key(key))
    for name, port in _wg_rows("listen-port", 2):
        result[name].port = int(port)
    for name, key, allowed in _wg_rows("allowed-ips", 3):
        result[name].peers[_key(key)] = _sorted_networks(_network(value) for value in _values(allowed))
    if counters:
        for name, key, timestamp in _wg_rows("latest-handshakes", 3):
            if name in result:
                result[name].handshakes[key] = int(timestamp)
        for name, key, rx, tx in _wg_rows("transfer", 4):
            if name in result:
                result[name].transfer[key] = (int(rx), int(tx))
    return result


def _addresses():
    result = {}
    for link in json.loads(_run("ip", "-j", "address", "show")):
        result[link["ifname"]] = {
            str(ipaddress.ip_interface(f"{info['local']}/{info['prefixlen']}"))
            for info in link.get("addr_info", [])
            if info["family"] in {"inet", "inet6"}
        }
    return result


def _routes():
    result = set()
    for family in ((), ("-6",)):
        values = json.loads(_run("ip", "-j", *family, "route", "show", "table", "all"))
        for route in values:
            dest = route.get("dst", "default")
            if dest != "default":
                network = ipaddress.ip_network(dest, strict=False)
                if network.prefixlen:
                    result.add((route.get("dev", ""), str(network)))
    return sorted(result)


def _configuration_ips(configs):
    for config in configs.values():
        for peers in config.peers.values():
            yield from peers


def _runtime_ips(runtime):
    for details in runtime.values():
        for peers in details.peers.values():
            yield from peers


def _view(name, config, live, addresses):
    peers = []
    configured = config.peers if config else {}
    running = live.peers if live else {}
    for key in sorted(configured.keys() | running.keys()):
        rx, tx = live.transfer.get(key, (0, 0)) if live else (0, 0)
        peers.append({
            "name": config.names.get(key, "") if config else "",
            "public_key": key,
            "allowed_ips": sorted(set(configured.get(key, ())) | set(running.get(key, ()))),
            "configured": key in configured,
            "runtime": key in running,
            "handshake": live.handshakes.get(key, 0) if live else 0,
            "rx": rx,
            "tx": tx,
        })
    public_key = live.public_key if live else ""
    if not public_key and config and config.private_key:
        public_key = _key(_run("wg", "pubkey", input_data=config.private_key + "\n"))
    return {
        "name": name, "public_key": public_key, "revision": _interface_revision(config, live, addresses),
        "addresses": sorted(addresses | (config.addresses if config else set())),
        "port": live.port if live else (config.port if config else 0), "peers": peers,
    }


def _interface_revision(config, live, addresses):
    return _digest({
        "config": _sha(config.data) if config else None,
        "public_key": live.public_key if live else None,
        "port": live.port if live else None,
        "peers": live.peers if live else None,
        "addresses": sorted(addresses),
    })


def _inventory(policy):
    configured_interfaces = set(policy.get("interfaces", []))
    configs = _configs(configured_interfaces)
    runtime = _runtime(counters=True)
    addresses = _addresses()
    observed = set(configs) | set(runtime)
    names = configured_interfaces | {name for name in observed if name.startswith(MANAGED_PREFIX)}
    vip = policy.get("cluster_vip", "")
    vip_owner = False
    if vip:
        address = ipaddress.ip_interface(vip).ip
        vip_owner = any(_address(item).ip == address for values in addresses.values() for item in values)
    return {"vip_owner": vip_owner, "interfaces": [
        _view(name, configs.get(name), runtime.get(name), addresses.get(name, set()))
        for name in sorted(names) if name in observed
    ]}


def _name(value):
    if not isinstance(value, str) or not INTERFACE_NAME.fullmatch(value):
        raise WireGuardError("Invalid WireGuard interface name")
    return value


def _unit(name):
    return f"wg-quick@{name}.service"


def _unit_info(name):
    return dict(
        line.split("=", 1)
        for line in _run(
            "systemctl", "show", "--property=LoadState,ActiveState,UnitFileState,FragmentPath,DropInPaths",
            _unit(name),
        ).splitlines()
    )


def _standard_unit(info):
    return (
        info.get("LoadState") == "loaded"
        and Path(info.get("FragmentPath", "")).name == "wg-quick@.service"
        and not info.get("DropInPaths")
    )


def _new_unit_available(name):
    info = _unit_info(name)
    if (
        not _standard_unit(info) or info.get("ActiveState") != "inactive"
        or info.get("UnitFileState") != "disabled"
    ):
        raise WireGuardError("A standard inactive and disabled wg-quick systemd unit is required")


def _validate_interface_addresses(values):
    addresses = _requested_cidrs(values, _address)
    _no_internal_overlap([address.network for address in addresses])
    for address in addresses:
        if (
            not address.network.prefixlen or address.ip.is_unspecified or address.ip.is_loopback
            or address.ip.is_multicast or address.ip.is_link_local
            or isinstance(address, ipaddress.IPv4Interface)
            and address.network.prefixlen < 31
            and address.ip in {address.network.network_address, address.network.broadcast_address}
        ):
            raise WireGuardError("Unsuitable WireGuard interface address")
    return addresses


def _peer_host_state(args, policy):
    name = _name(args["interface"])
    if name not in policy.get("interfaces", []) and not name.startswith(MANAGED_PREFIX):
        raise WireGuardError("WireGuard interface is outside the configured scope")
    configs, runtime, addresses = _configs(), _runtime(), _addresses()
    if name not in configs or name not in runtime or not runtime[name].public_key:
        raise WireGuardError("Peer changes require an active WireGuard interface with a persistent configuration")
    config = _read_config(CONFIG_DIR / f"{name}.conf", private=True)
    if config.data != configs[name].data:
        raise WireGuardError("WireGuard configuration changed during inspection")
    if not config.has_interface or config.save_config:
        raise WireGuardError("Peer changes require a WireGuard Interface section and SaveConfig disabled")
    return name, configs, runtime, addresses, config


def _peer_preflight(args, policy):
    peer_name = args["name"]
    if not isinstance(peer_name, str) or not PEER_NAME.fullmatch(peer_name) or peer_name != peer_name.strip():
        raise WireGuardError("Invalid WireGuard peer name")
    public_key = _key(args["public_key"])
    networks = _requested_cidrs(args["allowed_ips"], _network)
    _no_internal_overlap(networks)
    name, configs, runtime, addresses, config = _peer_host_state(args, policy)
    live = runtime[name]
    if public_key in config.peers or public_key in live.peers or public_key == live.public_key:
        raise WireGuardError("WireGuard public key already belongs to this interface")
    peer_ips = [ipaddress.ip_network(value) for value in (*_configuration_ips(configs), *_runtime_ips(runtime))]
    host_ips = {
        _address(value).ip for values in (*addresses.values(), *(config.addresses for config in configs.values()))
        for value in values
    }
    covered = [_address(value).network for value in addresses.get(name, ())]
    for iface, route in _routes():
        if iface == name:
            covered.append(ipaddress.ip_network(route))
    for network in networks:
        if any(_overlap(network, other) for other in peer_ips) or any(ip in network for ip in host_ips):
            raise WireGuardError("AllowedIPs overlap an existing peer or local address")
        if not any(_inside(network, route) for route in covered):
            raise WireGuardError("AllowedIPs need an existing route through the selected interface")
    summary = {"interface": name, "name": peer_name, "public_key": public_key,
               "allowed_ips": list(_sorted_networks(networks))}
    revision = _digest({"request": summary, "current": _interface_revision(config, live, addresses.get(name, set()))})
    return summary, revision, config, live


def _peer_sections(data, key):
    """Locate one peer without reformatting the rest of a wg-quick file."""
    lines = data.splitlines(keepends=True)
    bare = [line.partition(b"#")[0].strip() for line in lines]
    headers = [index for index, line in enumerate(bare) if line.startswith(b"[") and line.endswith(b"]")]
    public_key = key.encode()
    for start, end in zip(headers, headers[1:] + [len(lines)]):
        if bare[start].lower() != b"[peer]":
            continue
        public_keys = []
        for line in bare[start + 1:end]:
            field, _, value = line.partition(b"=")
            if field.strip().lower() == b"publickey":
                public_keys.append(value.strip())
        if public_key not in public_keys:
            continue
        if len(public_keys) != 1:
            raise WireGuardError("Ambiguous WireGuard peer public key in this section")
        while end > start + 1 and not bare[end - 1]:
            end -= 1
        before = lines[:start]
        # Preserve comments between peers except for the removed peer's own label.
        for index in range(start - 1, -1, -1):
            if bare[index]:
                break
            if lines[index].lstrip().lower().startswith(b"# peer:"):
                del before[index]
                break
        return b"".join(lines[start:end]), b"".join(before + lines[end:])
    raise WireGuardError("WireGuard peer section could not be identified")


def _runtime_peer_section(name, key):
    section, _ = _peer_sections((_run("wg", "showconf", name) + "\n").encode(), key)
    return section


def _fixed_peer_digest(section):
    # A roaming endpoint can change between preview, apply, and rollback.
    return _sha(b"\n".join(line for line in section.splitlines()
                           if line.partition(b"=")[0].strip().lower() != b"endpoint"))


def _revoke_preflight(args, policy):
    key = _key(args["public_key"])
    name, _, runtime, addresses, config = _peer_host_state(args, policy)
    live = runtime[name]
    if (key in config.peers) != (key in live.peers) or config.peers.get(key) != live.peers.get(key):
        raise WireGuardError("WireGuard peer differs between persistent and live state")
    present = key in live.peers
    summary = {"interface": name, "public_key": key, "present": present,
               "name": config.names.get(key, ""), "allowed_ips": list(live.peers.get(key, ()))}
    runtime_section = installed = None
    if present:
        _, installed = _peer_sections(config.data, key)
        runtime_section = _runtime_peer_section(name, key)
    revision = _digest({
        "request": summary, "current": _interface_revision(config, live, addresses.get(name, set())),
        "runtime_options": _fixed_peer_digest(runtime_section) if present else None,
    })
    return summary, revision, config, live, installed, runtime_section


def _interface_preflight(args, policy):
    name = _name(args["interface"])
    if policy.get("allow_new_interfaces") is not True or not name.startswith(MANAGED_PREFIX):
        raise WireGuardError("Only new interfaces with the wg-nx prefix are enabled")
    port = args["port"]
    if type(port) is not int or not 1 <= port <= 65535:
        raise WireGuardError("Invalid WireGuard UDP port")
    addresses = _validate_interface_addresses(args["addresses"])
    configs, runtime, links = _configs(), _runtime(), _addresses()
    if name in configs or name in runtime or name in links or name in policy.get("interfaces", []):
        raise WireGuardError("WireGuard interface name is already in use")
    if (
        any(config.port == port for config in configs.values())
        or any(details.port == port for details in runtime.values())
        or _run("ss", "-H", "-u", "-a", "-n", f"sport = :{port}")
    ):
        raise WireGuardError("WireGuard UDP port is already in use")
    _new_unit_available(name)
    routes = _routes()
    occupied = {
        *(_address(value).network for addresses in links.values() for value in addresses),
        *(_address(value).network for config in configs.values() for value in config.addresses),
        *(ipaddress.ip_network(value) for value in _configuration_ips(configs)),
        *(ipaddress.ip_network(value) for value in _runtime_ips(runtime)),
        *(ipaddress.ip_network(value) for _, value in routes),
    }
    if any(_overlap(address.network, other) for address in addresses for other in occupied):
        raise WireGuardError("WireGuard addresses overlap an existing interface, route or peer")
    summary = {"interface": name, "addresses": sorted(map(str, addresses)), "port": port}
    return summary, _digest({"request": summary, "occupied": sorted(map(str, occupied))})


def _state_path(token):
    if not isinstance(token, str) or not TOKEN.fullmatch(token):
        raise WireGuardError("Invalid WireGuard rollback token")
    return STATE_DIR / token


def _private_dir(path):
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or _mode(info) != 0o700:
        raise WireGuardError("WireGuard state directory ownership or mode is invalid")


def _store_state(path, state):
    _write_file(path / "state.json", json.dumps(state, sort_keys=True).encode())


def _record(state, before=None, *, token=None, runtime_before=None):
    STATE_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    _private_dir(STATE_DIR)
    path = _state_path(secrets.token_hex(16) if token is None else token)
    path.mkdir(mode=0o700)
    if before is not None:
        _write_file(path / "before.conf", before, exclusive=True)
    if runtime_before is not None:
        _write_file(path / "before-peer.conf", runtime_before, exclusive=True)
    _store_state(path, state)
    _sync_dir(STATE_DIR)
    return path


def _matches(actual, expected):
    if not isinstance(actual, str) or not REVISION.fullmatch(actual) or actual != expected:
        raise WireGuardError("WireGuard preview is stale or differs from the request")


def _current_digest(path):
    try:
        return _sha(_read_file(path, private=True))
    except FileNotFoundError:
        return None


def _live_interface(name, public_key):
    current = _runtime().get(name)
    if current is None or current.public_key != public_key:
        raise WireGuardError("WireGuard live interface identity changed")
    return current


def _restore_peer(path, state):
    name, key = state["interface"], state["public_key"]
    target = CONFIG_DIR / f"{name}.conf"
    current = _current_digest(target)
    peers = dict(_live_interface(name, state["server_public_key"]).peers)
    added = peers.pop(key, None)
    allowed = set(state["allowed_ips"])
    if (
        current not in {state["before_config"], state["after_config"]}
        or _digest(peers) != state["before_peers"]
        or added is not None and (
            not set(added).issubset(allowed)
            or state["status"] == "committed" and set(added) != allowed
        )
    ):
        raise WireGuardError("WireGuard rollback refused because configuration or live peers changed")
    before = _read_file(path / "before.conf", private=True)
    if _sha(before) != state["before_config"]:
        raise WireGuardError("WireGuard backup failed integrity verification")
    if added is not None:
        _run("wg", "set", name, "peer", key, "remove")
    if current == state["after_config"]:
        _write_file(target, before)
    if (
        _current_digest(target) != state["before_config"]
        or _digest(_live_interface(name, state["server_public_key"]).peers) != state["before_peers"]
    ):
        raise WireGuardError("WireGuard peer rollback verification failed")


def _restore_revoked_peer(path, state):
    name, key = state["interface"], state["public_key"]
    target = CONFIG_DIR / f"{name}.conf"
    current = _current_digest(target)
    peers = dict(_live_interface(name, state["server_public_key"]).peers)
    existing = peers.pop(key, None)
    if (
        current not in {state["before_config"], state["after_config"]}
        or _digest(peers) != state["after_peers"]
        or existing is not None and list(existing) != state["allowed_ips"]
    ):
        raise WireGuardError("WireGuard rollback refused because configuration or live peers changed")
    before = _read_file(path / "before.conf", private=True)
    peer = _read_file(path / "before-peer.conf", private=True)
    if _sha(before) != state["before_config"] or _sha(peer) != state["before_runtime"]:
        raise WireGuardError("WireGuard backup failed integrity verification")
    expected_options = _fixed_peer_digest(peer)
    if existing is not None and _fixed_peer_digest(_runtime_peer_section(name, key)) != expected_options:
        raise WireGuardError("WireGuard rollback refused because peer settings changed")
    if existing is None:
        _run("wg", "addconf", name, "/dev/stdin", input_data=peer.decode())
    if current == state["after_config"]:
        _write_file(target, before)
    if (
        _current_digest(target) != state["before_config"]
        or _digest(_live_interface(name, state["server_public_key"]).peers) != state["before_peers"]
        or _fixed_peer_digest(_runtime_peer_section(name, key)) != expected_options
    ):
        raise WireGuardError("WireGuard peer rollback verification failed")


def _managed_addresses(addresses):
    return {value for value in addresses if not _address(value).ip.is_link_local}


def _restore_interface(state):
    name = state["interface"]
    target = CONFIG_DIR / f"{name}.conf"
    config_digest = _current_digest(target)
    live = _runtime().get(name)
    addresses = _addresses()
    unit = _unit(name)
    info = _unit_info(name)
    if not _standard_unit(info) or info.get("UnitFileState") not in {"enabled", "disabled"}:
        raise WireGuardError("WireGuard rollback refused because the systemd unit changed")
    if config_digest not in {None, state["after_config"]}:
        raise WireGuardError("WireGuard rollback refused because the interface configuration changed")
    if live:
        actual = _managed_addresses(addresses.get(name, set()))
        expected = set(state["addresses"])
        partial = state["status"] == "prepared"
        preparing = partial and info.get("ActiveState") in {"activating", "deactivating"}
        if (
            config_digest is None or live.peers
            or live.port not in ({0, state["port"]} if preparing else {state["port"]})
            or live.public_key not in ({"", state["public_key"]} if preparing else {state["public_key"]})
            or (not actual.issubset(expected) if partial else actual != expected)
        ):
            raise WireGuardError("WireGuard rollback refused because the live interface changed")
    if name in addresses and not live:
        raise WireGuardError("WireGuard rollback refused because the link changed type")
    if config_digest is None and (info.get("ActiveState") == "active" or info.get("UnitFileState") == "enabled"):
        raise WireGuardError("WireGuard rollback refused because the systemd unit changed")
    if info.get("ActiveState") not in {"inactive", "failed"}:
        _run("systemctl", "stop", unit)
    if info.get("UnitFileState") == "enabled":
        _run("systemctl", "disable", unit)
    remaining_link = _runtime().get(name)
    if state["status"] == "prepared" and remaining_link and (
        remaining_link.public_key == state["public_key"] and not remaining_link.peers
        and remaining_link.port == state["port"]
        and _managed_addresses(_addresses().get(name, set())).issubset(state["addresses"])
    ):
        _run("ip", "link", "delete", "dev", name)
    info = _unit_info(name)
    if name in _runtime() or name in _addresses() or info.get("ActiveState") not in {"inactive", "failed"}:
        raise WireGuardError("WireGuard interface removal could not be verified")
    if info.get("UnitFileState") != "disabled":
        raise WireGuardError("WireGuard unit disable could not be verified")
    if _current_digest(target) != config_digest:
        raise WireGuardError("WireGuard rollback refused because the interface configuration changed")
    if config_digest is not None:
        target.unlink()
        _sync_dir(target.parent)


def _restore(path, state):
    if state["kind"] == "peer":
        _restore_peer(path, state)
    elif state["kind"] == "revoked_peer":
        _restore_revoked_peer(path, state)
    else:
        _restore_interface(state)
    state["status"] = "rolled_back"
    _store_state(path, state)


def _recover(path, state):
    try:
        _restore(path, state)
    except (OSError, KeyError, TypeError, ValueError):
        raise WireGuardRecoveryError(path.name) from None
    raise WireGuardError("WireGuard change failed and was rolled back") from None


def _apply_peer(summary, config, live):
    name, key, allowed = summary["interface"], summary["public_key"], summary["allowed_ips"]
    target = CONFIG_DIR / f"{name}.conf"
    installed = config.data + (
        f"\n\n# peer: {summary['name']}\n[Peer]\nPublicKey = {key}\nAllowedIPs = {', '.join(allowed)}\n"
    ).encode()
    peers = dict(live.peers)
    peers[key] = tuple(allowed)
    state = {
        "kind": "peer", "interface": name, "public_key": key, "status": "prepared",
        "server_public_key": live.public_key, "allowed_ips": allowed, "before_config": _sha(config.data), "after_config": _sha(installed),
        "before_peers": _digest(live.peers), "after_peers": _digest(peers),
    }
    if (
        _current_digest(target) != state["before_config"]
        or _digest(_live_interface(name, live.public_key).peers) != state["before_peers"]
    ):
        raise WireGuardError("WireGuard interface changed during apply")
    path = _record(state, config.data)
    try:
        _write_file(target, installed)
        _run("wg", "set", name, "peer", key, "allowed-ips", ",".join(allowed))
        after = _read_config(target, private=True)
        after_live = _live_interface(name, live.public_key)
        if _sha(after.data) != state["after_config"] or _digest(after_live.peers) != state["after_peers"]:
            raise WireGuardError("WireGuard peer change could not be verified")
        revision = _interface_revision(after, after_live, _addresses().get(name, set()))
        _store_state(path, {**state, "status": "committed"})
    except (OSError, KeyError, TypeError, ValueError):
        _recover(path, state)
    return {"token": path.name, "summary": summary, "revision": revision}


def _revoke_peer(summary, revision, config, live, installed, runtime_section):
    if not summary["present"]:
        return {"summary": summary, "revision": revision}
    name, key = summary["interface"], summary["public_key"]
    target = CONFIG_DIR / f"{name}.conf"
    peers = dict(live.peers)
    del peers[key]
    state = {
        "kind": "revoked_peer", "interface": name, "public_key": key, "status": "prepared",
        "server_public_key": live.public_key, "allowed_ips": summary["allowed_ips"],
        "before_config": _sha(config.data), "after_config": _sha(installed),
        "before_peers": _digest(live.peers), "after_peers": _digest(peers),
        "before_runtime": _sha(runtime_section),
    }
    if (
        _current_digest(target) != state["before_config"]
        or _digest(_live_interface(name, live.public_key).peers) != state["before_peers"]
        or _fixed_peer_digest(_runtime_peer_section(name, key)) != _fixed_peer_digest(runtime_section)
    ):
        raise WireGuardError("WireGuard interface changed during apply")
    path = _record(state, config.data, runtime_before=runtime_section)
    try:
        _write_file(target, installed)
        _run("wg", "set", name, "peer", key, "remove")
        after = _read_config(target, private=True)
        after_live = _live_interface(name, live.public_key)
        if _sha(after.data) != state["after_config"] or _digest(after_live.peers) != state["after_peers"]:
            raise WireGuardError("WireGuard revocation could not be verified")
        revision = _interface_revision(after, after_live, _addresses().get(name, set()))
        _store_state(path, {**state, "status": "committed"})
    except (OSError, KeyError, TypeError, ValueError):
        _recover(path, state)
    return {"token": path.name, "summary": summary, "revision": revision}


def _apply_interface(summary, *, token=None):
    name, addresses, port = summary["interface"], summary["addresses"], summary["port"]
    private_key = _key(_run("wg", "genkey"))
    public_key = _key(_run("wg", "pubkey", input_data=private_key + "\n"))
    installed = (
        f"[Interface]\nAddress = {', '.join(addresses)}\nListenPort = {port}\nPrivateKey = {private_key}\n"
    ).encode()
    state = {
        "kind": "interface", "interface": name, "addresses": addresses, "port": port,
        "public_key": public_key, "after_config": _sha(installed), "status": "prepared",
    }
    CONFIG_DIR.mkdir(mode=0o700, exist_ok=True)
    _check_config_dir()
    path = _record(state, token=token)
    target = CONFIG_DIR / f"{name}.conf"
    try:
        _write_file(target, installed, exclusive=True)
        _run("systemctl", "enable", _unit(name))
        _run("systemctl", "start", _unit(name))
        live = _runtime().get(name)
        actual_addresses = _addresses().get(name, set())
        info = _unit_info(name)
        if (
            not live or live.public_key != public_key or live.port != port or live.peers
            or _managed_addresses(actual_addresses) != set(addresses)
            or _current_digest(target) != state["after_config"]
            or info.get("ActiveState") != "active" or info.get("UnitFileState") != "enabled"
        ):
            raise WireGuardError("WireGuard interface creation could not be verified")
        revision = _interface_revision(_read_config(target, private=True), live, actual_addresses)
        _store_state(path, {**state, "status": "committed"})
    except (OSError, KeyError, TypeError, ValueError):
        _recover(path, state)
    return {"token": path.name, "public_key": public_key, "summary": summary, "revision": revision}


def _peer_routes():
    if __package__:
        from . import peer_routes
    else:
        import peer_routes
    return peer_routes


def _rollback(args, policy):
    path = _state_path(args["token"])
    if not STATE_DIR.exists() or not path.exists():
        raise WireGuardError("Unknown WireGuard rollback token")
    _private_dir(STATE_DIR)
    _private_dir(path)
    state = json.loads(_read_file(path / "state.json", private=True))
    name = _name(state["interface"])
    if name not in policy.get("interfaces", []) and not name.startswith(MANAGED_PREFIX):
        raise WireGuardError("WireGuard interface is outside the configured scope")
    if state["kind"] not in {"peer", "revoked_peer", "interface"} or state["status"] not in {"prepared", "committed", "rolled_back"}:
        raise WireGuardError("Invalid WireGuard rollback record")
    if state["status"] != "rolled_back":
        if state["kind"] in {"peer", "interface"}:
            _peer_routes().guard_wireguard_rollback(state)
        _check_config_dir()
        _restore(path, state)
    return {"rolled_back": True, "interface": name}


def handle(op, args, policy):
    """Dispatch an allowlisted operation under the agent's transaction lock."""
    _require_root()
    fields = {
        "wg.inventory": set(),
        "wg.peer.preview": {"interface", "name", "public_key", "allowed_ips"},
        "wg.peer.apply": {"interface", "name", "public_key", "allowed_ips", "revision"},
        "wg.revoke.preview": {"interface", "public_key"},
        "wg.revoke.apply": {"interface", "public_key", "revision"},
        "wg.interface.preview": {"interface", "addresses", "port"},
        "wg.interface.apply": {"interface", "addresses", "port", "revision"},
        "wg.rollback": {"token"},
    }
    if not isinstance(op, str) or op not in fields or not isinstance(args, dict) or args.keys() != fields[op]:
        raise WireGuardError("Unsupported WireGuard operation or arguments")
    try:
        if op == "wg.inventory":
            return _inventory(policy)
        if op == "wg.rollback":
            return _rollback(args, policy)
        if op.startswith("wg.peer."):
            _peer_routes().guard_wireguard(op, args)
            summary, revision, config, live = _peer_preflight(args, policy)
            if op.endswith(".apply"):
                _matches(args["revision"], revision)
                return _apply_peer(summary, config, live)
        elif op.startswith("wg.revoke."):
            _peer_routes().guard_wireguard(op, args)
            summary, revision, config, live, installed, runtime_section = _revoke_preflight(args, policy)
            if op.endswith(".apply"):
                _matches(args["revision"], revision)
                return _revoke_peer(summary, revision, config, live, installed, runtime_section)
        else:
            summary, revision = _interface_preflight(args, policy)
            if op.endswith(".apply"):
                _matches(args["revision"], revision)
                return _apply_interface(summary)
        return {"summary": summary, "revision": revision}
    except WireGuardError:
        raise
    except (OSError, KeyError, TypeError, ValueError):
        raise WireGuardError("WireGuard host state could not be read or updated safely") from None
