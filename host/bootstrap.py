"""Provision the first WireGuard gateway during a fresh installation."""

from __future__ import annotations

import ipaddress
import json
import os
from pathlib import Path
import re
import secrets

if __package__:
    from . import cluster, gateway, wireguard
else:
    import cluster
    import gateway
    import wireguard


STATE = Path("/var/lib/nx-network-agent/bootstrap-gateway.json")
PRIVATE_NETWORKS = tuple(map(ipaddress.IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))
POOLS = tuple(map(ipaddress.IPv4Interface, (
    "10.88.0.1/24", "10.89.27.1/24", "172.30.211.1/24", "172.31.240.1/24",
    "192.168.230.1/24", "192.168.241.1/24",
)))
PORTS = range(51820, 51840)
DEPLOYMENTS = {"auto", "router", "public"}
DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def is_public(ip):
    return ip.is_global and not ip.is_multicast and not ip.is_reserved


def private(ip):
    return any(ip in network for network in PRIVATE_NETWORKS)


def uplink_address():
    # This is a local kernel lookup. No probes leave the host.
    routes = json.loads(cluster.run("ip", "-j", "-4", "route", "get", "1.1.1.1").stdout)
    require(isinstance(routes, list) and len(routes) == 1, "No unambiguous IPv4 route for the gateway")
    route = routes[0]
    try:
        selected = ipaddress.IPv4Address(route.get("prefsrc", route.get("src")))
    except ipaddress.AddressValueError:
        raise ValueError("No usable IPv4 source address for the gateway") from None
    require(private(selected) or is_public(selected), "The selected uplink IPv4 address is unsupported")
    addresses = wireguard._addresses().get(route.get("dev"), ())
    matches = [interface for address in addresses
               if (interface := ipaddress.ip_interface(address)).ip == selected]
    require(len(matches) == 1, "The selected IPv4 source is not uniquely assigned to its interface")
    return matches[0]


def parse_endpoint(value):
    require(isinstance(value, str) and 0 < len(value) <= 260 and not any(ch.isspace() for ch in value),
            "Use an IPv4 address or hostname and an optional external UDP port")
    host, separator, raw_port = value.partition(":")
    port = None
    if separator:
        require(re.fullmatch(r"[0-9]{1,5}", raw_port) and 1 <= int(raw_port) <= 65535,
                "Invalid external WireGuard UDP port")
        port = int(raw_port)
    host = host.lower().removesuffix(".")
    try:
        address = ipaddress.IPv4Address(host)
    except ipaddress.AddressValueError:
        labels = host.split(".")
        require(len(host) <= 253 and all(DNS_LABEL.fullmatch(label) for label in labels)
                and not all(label.isdecimal() for label in labels), "Invalid WireGuard endpoint hostname")
        return host, port, None
    require(private(address) or is_public(address), "WireGuard endpoint must be a usable IPv4 address")
    return str(address), port, address


def choose_deployment(mode, uplink, endpoint):
    if mode == "auto":
        mode = "public" if is_public(uplink.ip) else "router"
    if mode == "router":
        require(any(uplink.network.subnet_of(network) for network in PRIVATE_NETWORKS)
                and uplink.network.prefixlen < 31,
                "Router deployment requires an assigned RFC1918 LAN address with a subnet")
    if endpoint is None:
        require(mode != "public" or is_public(uplink.ip),
                "Enter a public WireGuard endpoint for a cloud host behind NAT")
        return mode, str(uplink.ip), None
    host, port, address = parse_endpoint(endpoint)
    if mode == "public":
        require(is_public(address) if address is not None else "." in host,
                "Public mode requires a global IPv4 address or a fully qualified hostname")
    return mode, host, port


def choose_wireguard(policy):
    configs, runtime, links = wireguard._configs(), wireguard._runtime(), wireguard._addresses()
    names = set(configs) | set(runtime) | set(links) | set(policy.get("interfaces", []))
    name = next((f"wg-nx{index}" for index in range(8) if f"wg-nx{index}" not in names), None)
    require(name is not None, "No unused managed WireGuard interface name is available")
    occupied = {
        *(ipaddress.ip_interface(address).network for entry in (*links.values(), *(c.addresses for c in configs.values()))
          for address in entry),
        *(ipaddress.ip_network(cidr) for cidr in wireguard._configuration_ips(configs)),
        *(ipaddress.ip_network(cidr) for cidr in wireguard._runtime_ips(runtime)),
        *(ipaddress.ip_network(cidr) for _, cidr in wireguard._routes()),
    }
    pool = next((candidate for candidate in POOLS if not any(
        candidate.network.overlaps(network) for network in occupied if network.version == 4)), None)
    require(pool is not None, "All automatic WireGuard subnets overlap an existing network")
    used_ports = {entry.port for entry in (*configs.values(), *runtime.values())}
    port = next((p for p in PORTS if p not in used_ports and not wireguard._run(
        "ss", "-H", "-u", "-a", "-n", f"sport = :{p}")), None)
    require(port is not None, "No free WireGuard UDP port in the automatic range 51820–51839")
    return {"interface": name, "addresses": [str(pool)], "port": port}, pool


def load_state():
    raw = cluster.read_file(STATE, private=True)
    if raw is None:
        return None
    state = json.loads(raw)
    require(isinstance(state, dict) and set(state) == {"phase", "request", "wg_token", "gateway_token", "defaults"}
            and state["phase"] in {"preparing", "committed"}, "Invalid gateway bootstrap state")
    for name in ("wg_token", "gateway_token"):
        cluster.validate_token(state[name])
    return state


def save(state):
    cluster.write_file(STATE, json.dumps(state, sort_keys=True).encode(), exclusive=False)


def public_defaults():
    state = load_state()
    if state is None or state["phase"] != "committed":
        return {}
    public_keys = {"deployment", "interface", "subnet", "address", "port", "endpoint",
                   "dns_address", "lan_address", "fake_ip_range"}
    return {key: value for key, value in state["defaults"].items() if key in public_keys}


def recover(state, rules):
    gateway.handle("gateway.rollback", {"token": state["gateway_token"]}, rules)
    token = state["wg_token"]
    if cluster.exists(wireguard._state_path(token) / "state.json"):
        wireguard.handle("wg.rollback", {"token": token}, rules["wg"])
    STATE.unlink()
    wireguard._sync_dir(STATE.parent)


def verify(defaults, rules):
    inventory = gateway.handle("gateway.inventory", {}, rules)
    require(inventory.get("enabled") is True and inventory.get("status") == "active"
            and inventory.get("interface") == defaults["interface"]
            and inventory.get("dns_mode") == "fake-ip"
            and inventory.get("dns_address") == defaults["dns_address"]
            and inventory.get("lan_dns") is bool(defaults.get("lan_address")),
            "Could not verify the WireGuard gateway and its DNS configuration")


def apply(args, rules):
    previous = load_state()
    if previous is not None:
        require(previous["request"] == args, "Gateway bootstrap already used different options")
        if previous["phase"] == "committed":
            verify(previous["defaults"], rules)
            return public_defaults()
        recover(previous, rules)
    inventory = gateway.handle("gateway.inventory", {}, rules)
    require(inventory.get("supported") is True and inventory.get("status") == "disabled",
            "Automatic setup requires an unused gateway on an addon-managed Mihomo host")
    uplink = uplink_address()
    mode, advertised_host, external_port = choose_deployment(args["deployment"], uplink, args.get("endpoint"))
    request, pool = choose_wireguard(rules["wg"])
    summary, _ = wireguard._interface_preflight(request, rules["wg"])
    defaults = {
        "deployment": mode, "interface": request["interface"], "subnet": str(pool.network),
        "address": str(pool), "port": request["port"],
        "endpoint": f"{advertised_host}:{external_port or request['port']}",
        "dns_address": str(pool.ip), "fake_ip_range": "198.18.0.0/16",
    }
    options = {"interface": request["interface"], "dns_mode": "fake-ip"}
    if mode == "router":
        defaults["lan_address"] = options["lan_address"] = str(uplink.ip)
    state = {"phase": "preparing", "request": args, "wg_token": secrets.token_hex(16),
             "gateway_token": secrets.token_hex(16), "defaults": defaults}
    save(state)
    try:
        wireguard._apply_interface(summary, token=state["wg_token"])
        preview = gateway.handle("gateway.preview", options, rules)
        gateway.handle("gateway.apply", {**options, "revision": preview["revision"],
                                         "token": state["gateway_token"]}, rules)
        verify(defaults, rules)
        save({**state, "phase": "committed"})
    except (OSError, ValueError, KeyError, RuntimeError):
        try:
            recover(state, rules)
        except (OSError, ValueError, KeyError, RuntimeError):
            raise RuntimeError("Gateway bootstrap failed and needs rollback recovery") from None
        raise
    return public_defaults()


def handle(op, args, rules):
    require(op == "bootstrap.apply" and isinstance(args, dict) and args.keys() in
            ({"deployment"}, {"deployment", "endpoint"}) and isinstance(args["deployment"], str)
            and args["deployment"] in DEPLOYMENTS, "Invalid gateway bootstrap operation or options")
    require(os.geteuid() == 0 and not os.environ.get("SSH_ORIGINAL_COMMAND")
            and os.environ.get("SUDO_USER") not in {"nx-network-admin", "nx-network-rpc"}
            and rules.get("bootstrap", {}).get("allow_setup") is True and gateway._write_allowed(rules)
            and rules["wg"].get("allow_new_interfaces") is True,
            "Gateway bootstrap requires the authorized local installer")
    if "endpoint" in args:
        parse_endpoint(args["endpoint"])
    return apply(args, rules)
