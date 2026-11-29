"""Transparent IPv4 egress for one explicitly managed WireGuard interface."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile

if __package__:
    from . import cluster, cluster_wg, mihomo, wireguard
else:
    import cluster
    import cluster_wg
    import mihomo
    import wireguard


TABLE = "nxnet_wg_mihomo"
ROUTE_TABLE = "20873"
PRIORITY = 10873
MARK = 0x4E58C631
UNIT = "nx-network-wireguard-gateway.service"
UNIT_DIR = Path("/etc/systemd/system")
EXECUTABLE = "/usr/local/lib/nx-network-agent/gateway.py"
RESERVED = "0.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, 224.0.0.0/4, 240.0.0.0/4"


def _require(condition, message):
    if not condition:
        raise ValueError(message)


def _run(*args, data=None, ok=(0,)):
    try:
        result = subprocess.run(
            args, input=data, capture_output=True, text=True, timeout=10, check=False,
            env=cluster.SAFE_ENV,
        )
    except (OSError, subprocess.TimeoutExpired):
        raise ValueError(f"{args[0]} is unavailable or timed out") from None
    if result.returncode not in ok:
        raise ValueError(f"{args[0]} could not verify or configure the WireGuard gateway")
    return result


def _state_path():
    return mihomo.STATE_DIR / mihomo.GATEWAY_STATE


def _hash_path():
    return mihomo.STATE_DIR / "wireguard-gateway-nft.sha256"


def _read_optional(path, *, private=False):
    try:
        return mihomo._read(path, private=private, limit=16384)[0]
    except FileNotFoundError:
        return None


def _load_state():
    raw = _read_optional(_state_path(), private=True)
    if raw is None:
        return None
    state = json.loads(raw)
    _require(isinstance(state, dict) and set(state) == {
        "interface", "networks", "public_key", "phase", "token", "revision",
    },
             "Invalid WireGuard gateway manifest")
    cluster.validate_token(state["token"])
    cluster_wg.managed_name(state["interface"])
    _require(state["phase"] in {"preparing", "applied", "reverting"} and state["networks"],
             "Invalid WireGuard gateway manifest")
    for cidr in state["networks"]:
        _require(str(ipaddress.IPv4Network(cidr)) == cidr, "Invalid WireGuard gateway network")
    return state


def _save_state(state):
    mihomo._write(_state_path(), mihomo._json_bytes(state))


def _write_allowed(rules):
    scopes = rules.get("write_scopes")
    return (rules.get("writes_enabled") is True
            and (scopes is None or isinstance(scopes, list) and {"mihomo", "wireguard"} <= set(scopes))
            and rules.get("wg", {}).get("allow_gateway") is True
            and rules.get("mihomo", {}).get("allow_install") is True)


def _is_owned(interface, public_key):
    if cluster.owns_wireguard(interface, public_key):
        return True
    if not cluster_wg.STATE.exists():
        return False
    wireguard._private_dir(cluster_wg.STATE)
    for directory in cluster_wg.STATE.iterdir():
        if not cluster.TOKEN.fullmatch(directory.name):
            continue
        wireguard._private_dir(directory)
        raw = _read_optional(cluster_wg.journal(directory), private=True)
        row = json.loads(raw) if raw is not None else {}
        if (row.get("phase"), row.get("interface"), row.get("profile", {}).get("public")) == (
                "committed", interface, public_key):
            return True
    return False


def _managed_profile(interface):
    name = cluster_wg.managed_name(interface)
    wireguard._check_config_dir()
    config = wireguard._read_config(wireguard.CONFIG_DIR / f"{name}.conf", private=True)
    profile = cluster_wg.parse_profile(config.data)
    _require(_is_owned(name, profile["public"]), "An addon-created or addon-cloned WireGuard interface is required")
    _require(all(ipaddress.ip_interface(address).version == 4 for address in profile["addresses"]),
             "The current WireGuard gateway requires IPv4 tunnel addresses")
    networks = sorted({str(ipaddress.IPv4Interface(address).network) for address in profile["addresses"]})
    return config, profile, networks


def _interface_facts(interface):
    config, profile, networks = _managed_profile(interface)
    name = cluster_wg.managed_name(interface)
    live = wireguard._runtime().get(name)
    addresses = wireguard._managed_addresses(wireguard._addresses().get(name, set()))
    _require(live is not None and cluster_wg.verified_live(name, profile),
             "The configured and running WireGuard settings differ")
    unit = wireguard._unit_info(name)
    _require(unit.get("ActiveState") == "active" and unit.get("UnitFileState") == "enabled",
             "The WireGuard systemd service must be active and enabled")
    return networks, wireguard._interface_revision(config, live, addresses), profile["public"]


def _nft_script(interface, networks, token):
    # Values interpolated below are canonical IPv4 CIDRs and a validated WG name
    # and transaction token. No rules match the LAN, WAN or another WireGuard device.
    addresses = ", ".join(networks)
    return f'''table inet {TABLE} {{
    comment "NX Network Admin {token}"
    chain prerouting {{
        type filter hook prerouting priority -150; policy accept;
        iifname "{interface}" jump wireguard
    }}
    chain wireguard {{
        meta nfproto ipv6 counter drop
        ip daddr {{ {RESERVED} }} counter drop
        fib daddr type local return
        ip daddr {{ {addresses} }} return
        meta mark != 0 counter drop
        meta l4proto {{ tcp, udp }} tproxy ip to 127.0.0.1:{mihomo.GATEWAY_PORT} meta mark set {MARK:#x} counter accept
        counter drop
    }}
    chain forward_guard {{
        type filter hook forward priority -150; policy accept;
        iifname "{interface}" meta nfproto ipv6 counter drop
        iifname "{interface}" ip daddr != {{ {addresses} }} counter drop
    }}
}}
'''


def _current_table():
    tables = json.loads(_run("nft", "-j", "list", "tables").stdout)["nftables"]
    if not any(item.get("table", {}).get("family") == "inet" and item["table"].get("name") == TABLE
               for item in tables):
        return None
    return _run("nft", "-s", "list", "table", "inet", TABLE).stdout


def _int(value):
    return int(str(value), 0)


def _routing():
    routes = _run("ip", "-j", "-4", "route", "show", "table", ROUTE_TABLE, ok=(0, 2))
    if routes.returncode == 2:
        _require("FIB table does not exist" in routes.stderr, "Could not read the gateway routing table")
        rows = []
    else:
        rows = json.loads(routes.stdout or "[]")
    _require(not rows or (len(rows) == 1 and rows[0].get("type") == "local" and
                          rows[0].get("dst") == "default" and rows[0].get("dev") == "lo" and
                          rows[0].keys() <= {"type", "dst", "dev", "protocol", "scope", "flags", "table"}),
             "The reserved gateway routing table is in use")
    found = False
    for rule in json.loads(_run("ip", "-j", "-4", "rule", "show").stdout):
        is_reserved = str(rule.get("table")) == ROUTE_TABLE or rule.get("priority") == PRIORITY
        if "fwmark" in rule:
            mask = _int(rule.get("fwmask", 0xFFFFFFFF))
            mark = _int(rule["fwmark"])
            is_reserved |= mark & mask == MARK & mask
        if not is_reserved:
            continue
        _require(not found and rule.get("priority") == PRIORITY and str(rule.get("table")) == ROUTE_TABLE
                 and rule.get("src", "all") == "all" and _int(rule.get("fwmark", -1)) == MARK
                 and _int(rule.get("fwmask", 0xFFFFFFFF)) == 0xFFFFFFFF
                 and rule.keys() <= {"priority", "src", "fwmark", "fwmask", "table", "protocol", "type"},
                 "The reserved gateway policy routing selector is in use")
        found = True
    return bool(rows), found


def _route_command(action):
    return ("ip", "-4", "route", action, "local", "0.0.0.0/0", "dev", "lo", "table", ROUTE_TABLE)


def _rule_command(action):
    return ("ip", "-4", "rule", action, "priority", str(PRIORITY), "fwmark",
            f"{MARK:#x}/0xffffffff", "lookup", ROUTE_TABLE)


def _verify_table(table, state):
    if table is None:
        return
    _require(f'comment "NX Network Admin {state["token"]}"' in table, "The gateway table is not owned by the addon")
    saved = _read_optional(_hash_path(), private=True)
    if saved is not None:
        _require(hashlib.sha256(table.encode()).hexdigest().encode() == saved,
                 "The gateway firewall rules changed outside the addon")


def _net_start(state):
    _, profile, networks = _managed_profile(state["interface"])
    _require(state["public_key"] == profile["public"] and state["networks"] == networks,
             "The WireGuard gateway interface changed outside the addon")
    table = _current_table()
    _verify_table(table, state)
    route, rule = _routing()
    if not route:
        _run(*_route_command("add"))
    if not rule:
        _run(*_rule_command("add"))
    if table is None:
        _run("nft", "-f", "-", data=_nft_script(state["interface"], state["networks"], state["token"]))
        table = _current_table()
        _verify_table(table, state)
        _require(table is not None, "Could not confirm the gateway firewall table")
    mihomo._write(_hash_path(), hashlib.sha256(table.encode()).hexdigest().encode())


def _net_remove(state):
    table = _current_table()
    _verify_table(table, state)
    route, rule = _routing()
    if table is not None:
        _run("nft", "delete", "table", "inet", TABLE)
    if rule:
        _run(*_rule_command("del"))
    if route:
        _run(*_route_command("del"))
    _hash_path().unlink(missing_ok=True)


def _gateway_files(interface):
    # Order the packet guard before WireGuard at boot. If TPROXY cannot intercept
    # (e.g. Mihomo has stopped), the terminal nft rule drops matching traffic.
    wg_unit = f"wg-quick@{interface}.service"
    return {
        UNIT_DIR / UNIT: f"""[Unit]
Description=NX Network Admin WireGuard traffic gateway
Before={wg_unit}
After=systemd-modules-load.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/bin/python3 {EXECUTABLE} --start

[Install]
WantedBy=multi-user.target
""".encode(),
        UNIT_DIR / (wg_unit + ".d") / "91-nx-network-gateway.conf": f"""[Unit]
Requires={UNIT}
After={UNIT}
""".encode(),
    }


def _healthy():
    settings = mihomo._controller_request(mihomo._managed_controller(), "GET", "/configs")
    if settings.get("tproxy-port") != mihomo.GATEWAY_PORT or settings.get("allow-lan") is not False:
        return False
    pid = _run("systemctl", "show", "-p", "MainPID", "--value", "mihomo.service").stdout.strip()
    if not pid.isdecimal() or pid == "0":
        return False
    listener = f"127.0.0.1:{mihomo.GATEWAY_PORT}"
    for protocol in ("t", "u"):
        rows = _port_bindings(protocol)
        if not rows or any(address != listener or not re.search(r"\bpid=" + pid + r"[,)]", row)
                           for address, row in rows):
            return False
    return True


def _port_bindings(protocol):
    rows = []
    for record in _run("ss", "-Hlnp" + protocol).stdout.splitlines():
        fields = record.split()
        if len(fields) >= 5 and fields[3].rsplit(":", 1)[-1] == str(mihomo.GATEWAY_PORT):
            rows.append((fields[3], record))
    return rows


def _plan(args, rules):
    _require(_write_allowed(rules), "Host policy does not allow a managed WireGuard gateway")
    interface = cluster_wg.managed_name(args["interface"])
    _require(_load_state() is None and _read_optional(_hash_path(), private=True) is None,
             "A WireGuard gateway is already configured on this host")
    networks, interface_revision, _ = _interface_facts(interface)
    host = mihomo._Host(rules["mihomo"])
    _require(host.managed, "The WireGuard gateway requires addon-managed Mihomo")
    mihomo._validate_managed_installation(mihomo._owned_manifest())
    mihomo._check_subscription_files(host.subscription_state)
    _require(not any(_read_optional(path) is not None for path in _gateway_files(interface)),
             "The managed gateway systemd paths are already in use")
    _require(not any(_port_bindings(protocol) for protocol in ("t", "u")),
             "The reserved Mihomo transparent proxy port is in use")
    _require(_current_table() is None and _routing() == (False, False),
             "The managed gateway firewall or routing resources are already in use")
    _run("nft", "-c", "-f", "-", data=_nft_script(interface, networks, "0" * 32))
    files = mihomo._subscription_files(host.subscription_state, gateway_enabled=False)
    revision = cluster.data_digest({
        "interface": interface_revision, "networks": networks,
        "manifest": mihomo._owned_manifest(), "subscriptions": host.subscription_state,
        "provider": mihomo._installed_hash(mihomo.MANAGED_PROVIDER),
        "generated": [hashlib.sha256(data).hexdigest() if data is not None else None for data in files.values()],
    })
    return {"revision": revision, "summary": {"interface": interface, "networks": networks,
                                             "ipv4": "tcp-udp", "ipv6": "blocked"}}


def _restore(state):
    interface = state["interface"]
    managed_files = _gateway_files(interface)
    for path, content in managed_files.items():
        _require(_read_optional(path) in (None, content), "The WireGuard gateway unit changed outside the addon")
    _verify_table(_current_table(), state)
    _routing()
    subscriptions = mihomo._subscription_state()
    expected = mihomo._subscription_files(subscriptions, gateway_enabled=True)
    before = mihomo._subscription_files(subscriptions, gateway_enabled=False)
    for path, body in before.items():
        _require(_read_optional(path) in (body, expected[path]), "The Mihomo gateway config changed outside the addon")
    _save_state({**state, "phase": "reverting"})
    for path, body in before.items():
        mihomo._set_subscription_file(path, body)
    mihomo._reload_subscriptions(subscriptions)
    # Remove the WireGuard dependency before disabling the gateway unit, so a
    # rollback does not stop the client's underlying tunnel.
    dropin = next(path for path in managed_files if path.name.endswith(".conf"))
    dropin.unlink(missing_ok=True)
    if (UNIT_DIR / UNIT).exists():
        _run("systemctl", "daemon-reload")
        _run("systemctl", "disable", "--now", UNIT)
    _net_remove(state)
    (UNIT_DIR / UNIT).unlink(missing_ok=True)
    _run("systemctl", "daemon-reload")
    _state_path().unlink()
    mihomo._sync_dir(_state_path().parent)


def _apply(args, rules):
    current = _load_state()
    if current is not None:
        _require(args.get("token") == current["token"] and args["interface"] == current["interface"]
                 and args["revision"] == current["revision"] and current["phase"] == "applied"
                 and _inventory(rules)["enabled"], "A WireGuard gateway already needs to be verified or rolled back")
        return {"token": current["token"], "revision": current["revision"],
                "summary": {"interface": current["interface"], "networks": current["networks"],
                            "ipv4": "tcp-udp", "ipv6": "blocked"}}
    plan = _plan(args, rules)
    _require(args["revision"] == plan["revision"], "WireGuard gateway preview is stale")
    token = args.get("token", secrets.token_hex(16))
    cluster.validate_token(token)
    interface = plan["summary"]["interface"]
    _, profile, _ = _managed_profile(interface)
    state = {"interface": interface, "networks": plan["summary"]["networks"],
             "public_key": profile["public"], "phase": "preparing", "token": token, "revision": plan["revision"]}
    subscriptions = mihomo._subscription_state()
    generated = mihomo._subscription_files(subscriptions, gateway_enabled=True)
    with tempfile.TemporaryDirectory(prefix="gateway-validate-", dir=mihomo.STATE_DIR) as private:
        temporary = Path(private)
        managed = temporary / "gateway.json"
        managed.write_bytes(generated[mihomo._subscription_active_config()])
        # A loaded subscription references systemd's credential path. The usual
        # candidate validator binds a private equivalent without exposing URLs.
        if subscriptions["subscriptions"]:
            mihomo._validate_subscription_candidate(subscriptions, gateway_enabled=True)
        else:
            mihomo._validate_config(mihomo.MANAGED_BINARY, managed, temporary)
    _save_state(state)
    try:
        for path, content in _gateway_files(interface).items():
            mihomo._set_subscription_file(path, content)
        _run("systemctl", "daemon-reload")
        _run("systemctl", "enable", "--now", UNIT)
        for path, content in generated.items():
            mihomo._set_subscription_file(path, content)
        mihomo._reload_subscriptions(subscriptions)
        _require(_healthy() and _routing() == (True, True) and _current_table() is not None,
                 "Could not verify the transparent WireGuard gateway")
        _save_state({**state, "phase": "applied"})
    except (OSError, ValueError) as error:
        try:
            _restore(state)
        except (OSError, ValueError) as rollback_error:
            raise RuntimeError("Gateway activation failed and needs rollback recovery") from rollback_error
        raise ValueError(f"Gateway activation was rolled back: {error}") from None
    return {**plan, "token": token}


def _inventory(rules):
    supported = _write_allowed(rules) and mihomo._owned_manifest() is not None and shutil.which("nft") is not None
    state = _load_state()
    result = {"supported": supported, "enabled": False, "interfaces": [], "status": "disabled"}
    if supported:
        for name in sorted(wireguard._runtime()):
            if not name.startswith(wireguard.MANAGED_PREFIX):
                continue
            try:
                _interface_facts(name)
            except (OSError, ValueError):
                continue
            result["interfaces"].append(name)
    if state is None:
        return result
    result["interface"] = state["interface"]
    result["status"] = "degraded"
    try:
        content = _current_table()
        if content is not None:
            _verify_table(content, state)
            if state["phase"] == "applied" and _healthy() and _routing() == (True, True):
                result.update(enabled=True, status="active")
    except (OSError, ValueError):
        pass
    return result


def handle(op, args, rules):
    if op == "gateway.inventory":
        return _inventory(rules)
    if op == "gateway.preview":
        return _plan(args, rules)
    _require(_write_allowed(rules), "Host policy does not allow updating a managed WireGuard gateway")
    with mihomo._locked():
        if op == "gateway.apply":
            mihomo._recover(rules["mihomo"])
            return _apply(args, rules)
        if op == "gateway.rollback":
            token = args["token"]
            cluster.validate_token(token)
            state = _load_state()
            if state is None:
                return {"rolled_back": True}
            _require(state["token"] == token, "The gateway rollback token does not match")
            _restore(state)
            return {"rolled_back": True}
    raise ValueError("Unknown WireGuard gateway operation")


if __name__ == "__main__":
    try:
        _require(os.geteuid() == 0 and sys.argv[1:] == ["--start"], "Unsupported gateway service command")
        os.umask(0o077)
        state = _load_state()
        _require(state is not None and state["phase"] in {"preparing", "applied"},
                 "The WireGuard gateway is not configured")
        _net_start(state)
    except (OSError, ValueError, KeyError) as error:
        print(str(error), file=sys.stderr)
        sys.exit(1)
