"""Source-aware routing for WireGuard peers on an existing Mihomo gateway."""

import ipaddress
import json
import re
import secrets
import stat
import tempfile
from collections import Counter, defaultdict
from pathlib import Path

import yaml

if __package__:
    from . import mihomo as m, wireguard as wg
else:
    import mihomo as m
    import wireguard as wg


COMMON = "PROXY"
MARKER = " # nx-wg-exit"
SOURCE = re.compile(r"\bSRC-IP-CIDR6?\s*,\s*([0-9a-fA-F.:]+/\d+)\b")
LEGACY = re.compile(r"^AND,\(\(SRC-IP-CIDR6?,([0-9a-fA-F.:]+/\d+)\),")
MATCHERS = {
    "RULE-SET", "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-WILDCARD",
    "GEOSITE", "GEOIP", "IP-CIDR", "IP-CIDR6", "IP-ASN", "IP-SUFFIX",
    "DST-PORT", "NETWORK", "AND", "OR", "NOT", "MATCH",
}


def _state_path():
    return m.STATE_DIR / "peer-exits.json"


def _host_addresses(values):
    try:
        addresses = [ipaddress.ip_network(value, strict=True) for value in values]
    except (ValueError, TypeError):
        return []
    if not 1 <= len(addresses) <= 16 or len(set(addresses)) != len(addresses):
        return []
    if any(network.prefixlen != network.max_prefixlen or network.network_address.is_unspecified
           or network.network_address.is_multicast or getattr(network.network_address, "ipv4_mapped", None)
           for network in addresses):
        return []
    return sorted(str(network) for network in addresses)


def read_state():
    try:
        _state_path().lstat()
        raw, _ = m._read(_state_path(), private=True)
    except FileNotFoundError:
        return []
    bindings = json.loads(raw)
    m._require(isinstance(bindings, list) and len(bindings) <= 256, "Invalid WireGuard VPN exit state")
    used_keys, used_addresses = set(), set()
    for pin in bindings:
        m._require(isinstance(pin, dict) and set(pin) == {"interface", "public_key", "addresses", "exit"},
                   "Invalid WireGuard VPN exit state")
        key = (wg._name(pin["interface"]), wg._key(pin["public_key"]))
        addresses = _host_addresses(pin["addresses"])
        m._require(addresses and addresses == pin["addresses"] and m._public_proxy_name(pin["exit"])
                   and key not in used_keys and not used_addresses.intersection(addresses),
                   "Invalid WireGuard VPN exit state")
        used_keys.add(key)
        used_addresses.update(addresses)
    return bindings


def guard_wireguard(op, args):
    """Avoid leaving a pinned source address behind for a different peer."""
    pins = read_state()
    if op.startswith("wg.revoke."):
        m._require(not any((pin["interface"], pin["public_key"]) == (args["interface"], args["public_key"]) for pin in pins),
                   "Reset the client's VPN exit before revoking its WireGuard profile")
    if op.startswith("wg.peer.") and isinstance(args["allowed_ips"], list):
        requested = set(_host_addresses([address.strip() for address in args["allowed_ips"] if isinstance(address, str)]))
        for pin in pins:
            m._require(not requested.intersection(pin["addresses"]),
                       "WireGuard address is reserved by an existing VPN exit assignment")


def guard_wireguard_rollback(state):
    for pin in read_state():
        if pin["interface"] != state["interface"]:
            continue
        if state["kind"] == "interface" or pin["public_key"] == state.get("public_key"):
            raise wg.WireGuardError("Reset the client's VPN exit before rolling back its WireGuard profile")


def _split(rule):
    """Split a logical Mihomo rule into its outer components."""
    depth, start = 0, 0
    result = []
    for index, char in enumerate(rule):
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
        elif char == "," and depth == 0:
            result.append(rule[start:index].strip())
            start = index + 1
        if depth < 0:
            return []
    return [*result, rule[start:].strip()] if depth == 0 else []


def _common_conditions(rule):
    tail = re.search(r",\s*PROXY\s*(?:,\s*(?:no-resolve|src)\s*)*$", rule)
    parts = _split(rule)
    if not parts:
        m._require(tail is None, "Unsupported rule targeting the common Mihomo VPN group")
        return None
    kind = parts[0]
    if kind == "MATCH":
        if parts == ["MATCH", COMMON]:
            return []
        m._require(tail is None, "Unsupported rule targeting the common Mihomo VPN group")
        return None
    if len(parts) < 3 or parts[2] != COMMON:
        # The target of a regular Mihomo rule is its third field. A malformed
        # shared predicate cannot silently escape assignment.
        m._require(tail is None, "Unsupported rule targeting the common Mihomo VPN group")
        return None
    m._require(kind in MATCHERS and parts[1] and all(item in ("no-resolve", "src") for item in parts[3:]),
               "Unsupported rule targeting the common Mihomo VPN group")
    if kind not in ("AND", "OR", "NOT"):
        m._require("(" not in parts[1] and ")" not in parts[1], "Unsupported nested Mihomo predicate")
    return [",".join([*parts[:2], *parts[3:]])]


def _layout(raw):
    src = raw.decode()
    try:
        m._require(not any(isinstance(event, yaml.AliasEvent) or getattr(event, "anchor", None)
                           for event in yaml.parse(src)), "WireGuard exit editing requires YAML without aliases")
        root = yaml.compose(src, Loader=yaml.SafeLoader)
    except yaml.YAMLError as error:
        raise ValueError("Invalid Mihomo YAML") from error
    m._require(isinstance(root, yaml.MappingNode), "Invalid Mihomo configuration")
    node = m._yaml_entry(root, "rules")
    m._require(isinstance(node, yaml.SequenceNode) and not node.flow_style and node.value,
               "WireGuard exit editing requires a block list of Mihomo rules")
    rules = m._yaml_object(raw).get("rules")
    m._require(isinstance(rules, list) and len(rules) == len(node.value)
               and all(isinstance(rule, str) for rule in rules), "Invalid Mihomo routing list")
    rows = []
    for scalar, rule in zip(node.value, rules):
        at = scalar.start_mark.index
        end = scalar.end_mark.index
        start = src.rfind("\n", 0, at) + 1
        line_end = src.find("\n", end)
        stop = line_end + 1 if line_end != -1 else len(src)
        suffix = src[end:stop].rstrip("\r\n")
        m._require(isinstance(scalar, yaml.ScalarNode) and "\n" not in src[at:end]
                   and re.fullmatch(r" *- +", src[start:at]), "Unsupported Mihomo rule layout")
        rows.append((rule, start, stop, src[start:at], suffix == MARKER))
    return src, rows


def _derived(base, pins):
    additions = []
    for rule in base:
        conditions = _common_conditions(rule) if pins else None
        rows = []
        if conditions is not None:
            for pin in pins:
                for address in pin["addresses"]:
                    terms = [f"SRC-IP-CIDR,{address}", *conditions]
                    predicate = terms[0] if len(terms) == 1 else "AND,(" + ",".join(f"({item})" for item in terms) + ")"
                    # Mihomo skips a UDP-incompatible target and continues to
                    # the next rule. Stop that traffic before the shared route.
                    rows.extend((f'{predicate},{pin["exit"]}', f"{predicate},REJECT"))
        additions.append(rows)
    return additions


def _render(raw, old, new, *, check=True):
    source, rows = _layout(raw)
    base_rows = [row for row in rows if not row[4]]
    base = [row[0] for row in base_rows]
    old_rules = _derived(base, old)
    expected = []
    for additions, original in zip(old_rules, base):
        expected.extend((value, True) for value in additions)
        expected.append((original, False))
    if check:
        m._require([(row[0], row[4]) for row in rows] == expected, "Managed WireGuard VPN rules have drifted")
        if old == new:
            return raw
    additions = _derived(base, new)
    edits = [(start, stop, "") for _, start, stop, _, owned in rows if owned]
    newline = "\r\n" if "\r\n" in source else "\n"
    for (_, start, _, prefix, _), added in zip(base_rows, additions):
        if added:
            edits.append((start, start, "".join(prefix + json.dumps(value, ensure_ascii=False) + MARKER + newline
                                                for value in added)))
    for start, stop, replacement in sorted(edits, reverse=True):
        source = source[:start] + replacement + source[stop:]
    candidate = source.encode()
    m._require(len(candidate) <= m.FILE_LIMIT, "Mihomo configuration exceeds its size limit")
    parsed = m._yaml_object(raw)
    parsed["rules"] = [row for added, original in zip(additions, base) for row in [*added, original]]
    m._require(m._yaml_object(candidate) == parsed, "WireGuard VPN rules modified unrelated configuration")
    return candidate


def refresh_rules(original, candidate):
    pins = read_state()
    if pins:
        _render(original, pins, pins)
        return _render(candidate, pins, pins, check=False)
    return candidate


def _source_subnet(value):
    try:
        return ipaddress.ip_network(value, strict=False)
    except ValueError:
        return None


def _classify_legacy(rules, exits):
    legacy, other = defaultdict(set), set()
    for rule in rules:
        if not isinstance(rule, str):
            continue
        parts = _split(rule)
        target = parts[2] if len(parts) >= 3 else ""
        if not target or target in {"DIRECT", "REJECT", "REJECT-DROP", COMMON}:
            continue
        match = LEGACY.match(rule)
        addresses = [match[1]] if match else []
        if len(parts) == 3 and parts[0] in {"SRC-IP-CIDR", "SRC-IP-CIDR6"}:
            addresses = _host_addresses([parts[1]])
        if addresses and target in exits:
            legacy[addresses[0]].add(target)
        else:
            other.update(SOURCE.findall(rule))
    return legacy, other


def _applicable_base(rules, addresses):
    sources = [ipaddress.ip_interface(address).ip for address in addresses]
    for rule in rules:
        match = LEGACY.match(rule)
        parts = _split(rule)
        source = match[1] if match else parts[1] if parts and parts[0] in {"SRC-IP-CIDR", "SRC-IP-CIDR6"} and len(parts) > 1 else ""
        subnet = _source_subnet(source)
        if subnet is None or any(ip in subnet for ip in sources):
            yield rule.strip()


def _exits(config, runtime):
    exits = set()
    for item in config.get("proxies") or []:
        if not isinstance(item, dict):
            continue
        name = item.get("name")
        if m._public_proxy_name(name) and name not in {"DIRECT", "REJECT", COMMON} and not item.get("dialer-proxy"):
            if (runtime.get(name) or {}).get("type") in m.SUBSCRIPTION_TYPES:
                exits.add(name)
    return sorted(exits)


def _gateway_exits(host, raw):
    config = m._yaml_object(raw)
    runtime = m._fallback_proxies(host)
    exits = _exits(config, runtime)
    common = runtime.get(COMMON) or {}
    m._require(config.get("mode", "rule") == "rule" and common.get("type") == "Fallback" and any(_common_conditions(rule) is not None
              for rule in config["rules"]), "No existing PROXY fallback and shared VPN rules")
    m._require((runtime.get("REJECT") or {}).get("type") == "Reject", "Native Mihomo REJECT is unavailable")
    return exits


def _configured_addresses(wg_policy):
    # Use confirmed addresses from the running interface as well as its
    # persistent peer definition; an inventory union would hide drift.
    allowed_interfaces = set(wg_policy.get("interfaces", []))
    configs = wg._configs()
    runtime = wg._runtime()
    peers = {}
    all_addresses = Counter(address for config in configs.values() for entries in config.peers.values() for address in entries)
    live_addresses = Counter(address for interface in runtime.values() for entries in interface.peers.values() for address in entries)
    covering = [ipaddress.ip_network(addr) for addr in all_addresses.keys() | live_addresses.keys()]
    covering = [network for network in covering if network.prefixlen != network.max_prefixlen]
    for interface, config in configs.items():
        if interface not in allowed_interfaces and not interface.startswith(wg.MANAGED_PREFIX):
            continue
        live = runtime.get(interface)
        for key, values in config.peers.items():
            addresses = _host_addresses(values)
            aligned = bool(addresses and live and addresses == _host_addresses(live.peers.get(key, ()))
                           and all(all_addresses[value] == live_addresses[value] == 1
                                   and not any(ipaddress.ip_interface(value).ip in network for network in covering)
                                   for value in addresses))
            peers[(interface, key)] = (addresses, aligned)
    return peers


def inventory(host, wg_policy):
    if host.managed or not host.controller or not host.config.exists():
        return {"supported": False, "exits": [], "peers": []}
    raw, _ = m._read(host.config)
    _, rows = _layout(raw)
    pins = read_state()
    _render(raw, pins, pins)
    exits = _gateway_exits(host, raw)
    assignments = {(pin["interface"], pin["public_key"]): pin for pin in pins}
    legacy, conflicts = _classify_legacy((row[0] for row in rows if not row[4]), exits)
    conflict_networks = [network for value in conflicts if (network := _source_subnet(value)) is not None]
    peers = []
    for (interface, key), (addresses, aligned) in _configured_addresses(wg_policy).items():
        pin = assignments.get((interface, key))
        old = set().union(*(legacy[address] for address in addresses))
        overlap = any(ipaddress.ip_interface(address).ip in network for address in addresses for network in conflict_networks)
        entry = {"interface": interface, "public_key": key, "addresses": addresses, "exit": "", "mode": "default",
                 "editable": bool(aligned and exits)}
        if pin:
            entry.update(exit=pin["exit"], mode="managed")
            if not aligned or pin["addresses"] != addresses or old or overlap:
                entry.update(mode="conflict", editable=False)
        elif len(old) == 1 and not overlap:
            entry.update(exit=next(iter(old)), mode="legacy", editable=False)
        elif len(old) > 1 or overlap:
            entry.update(mode="conflict", editable=False)
        peers.append(entry)
    return {"supported": True, "exits": exits, "peers": peers}


def _plan(host, wg_policy, args):
    m._require(not host.managed, "WireGuard exit editing requires an existing operator-managed Mihomo gateway")
    interface, key, exit_name = args["interface"], args["public_key"], args["exit"]
    wg._name(interface)
    wg._key(key)
    m._require(isinstance(exit_name, str) and (exit_name == "" or m._public_proxy_name(exit_name)),
               "Invalid WireGuard VPN exit")
    m._adopted_live_config(host)
    m._require(m._controller_request(host.controller, "GET", "/configs").get("mode") == "rule",
               "Mihomo must run in rule mode before changing a WireGuard VPN exit")
    raw, info = m._read(host.config)
    _check_runtime_rules(host, raw)
    old = read_state()
    view = inventory(host, wg_policy)
    peer = next((entry for entry in view["peers"] if entry["interface"] == interface and entry["public_key"] == key), None)
    m._require(peer and peer["editable"], "WireGuard peer is absent, has conflicting addresses or uses an existing manual rule")
    m._require(exit_name == "" or exit_name in view["exits"], "Select an existing individual Mihomo VPN exit")
    new = [pin for pin in old if (pin["interface"], pin["public_key"]) != (interface, key)]
    m._require(len(new) < 256 or not exit_name, "Too many WireGuard VPN exit assignments")
    if exit_name:
        m._require(not any(set(pin["addresses"]).intersection(peer["addresses"]) for pin in new),
                   "Another VPN exit assignment already covers this source address")
        new.append({"interface": interface, "public_key": key, "addresses": peer["addresses"], "exit": exit_name})
    new.sort(key=lambda item: (item["interface"], item["public_key"]))
    candidate = _render(raw, old, new)
    base = [rule for rule, _, _, _, owned in _layout(raw)[1] if not owned]
    conditions = [condition for rule in base if (condition := _common_conditions(rule)) is not None]
    shared_policy = m._digest(m._json_bytes(list(_applicable_base(base, peer["addresses"]))))
    summary = {"interface": interface, "addresses": peer["addresses"], "before": peer["exit"], "after": exit_name,
               "affected_rules": len(conditions)}
    transaction = {"kind": "peer_exit", "status": "pending", "target": m._target_revision(host),
                   "before": m._digest(raw), "after": m._digest(candidate), "pins_before": old, "pins_after": new,
                   "runtime": m._fallback_runtime(m._fallback_proxies(host)),
                   "mode": stat.S_IMODE(info.st_mode), "uid": info.st_uid, "gid": info.st_gid}
    revision = m._digest(m._json_bytes({"summary": summary, **transaction}))
    return {"revision": revision, "summary": summary, "state_fingerprint": shared_policy}, raw, candidate, transaction


def preview(host, policy, args):
    return _plan(host, policy, args)[0]


def _write_state(pins):
    if pins:
        m._write(_state_path(), m._json_bytes(pins))
    else:
        _state_path().unlink(missing_ok=True)
        m._sync_dir(m.STATE_DIR)


def _check_runtime_rules(host, config):
    wanted = m._yaml_object(config)["rules"]
    rules = m._controller_request(host.controller, "GET", "/rules").get("rules")
    m._require(isinstance(rules, list) and len(rules) == len(wanted), "Mihomo route count does not match the candidate")
    for line, live in zip(wanted, rules):
        parts = _split(line)
        target = parts[1] if len(parts) == 2 else parts[2] if len(parts) >= 3 else None
        if target is not None:
            m._require(isinstance(live, dict) and live.get("proxy") == target
                       and not (live.get("extra") or {}).get("disabled"),
                       "Mihomo runtime rule order does not match the candidate")


def check_rollback(host, transaction, *, pending):
    m._require(not host.managed and m._target_revision(host) == transaction["target"],
               "WireGuard exit rollback refused after target drift")
    m._adopted_live_config(host)
    raw, meta = m._read(host.config)
    checksum = m._digest(raw)
    allowed = {transaction["after"]}
    if pending:
        allowed.add(transaction["before"])
    pins = read_state()
    m._require(checksum in allowed and (pins == transaction["pins_after"] or pending and pins == transaction["pins_before"])
               and (stat.S_IMODE(meta.st_mode), meta.st_uid, meta.st_gid) ==
               (transaction["mode"], transaction["uid"], transaction["gid"]),
               "WireGuard exit configuration or assignment changed after the operation")
    if not pending:
        m._require(m._fallback_runtime(m._fallback_proxies(host)) == transaction["runtime"],
                   "Mihomo exit selection changed after the operation")
    return checksum


def restore(host, transaction):
    checksum = check_rollback(host, transaction, pending=True)
    original, _ = m._read(m._adopted_config_snapshot(transaction["before"]), private=True)
    m._require(m._digest(original) == transaction["before"], "Invalid WireGuard VPN configuration backup")
    if checksum != transaction["before"]:
        m._write(host.config, original, transaction["mode"], (transaction["uid"], transaction["gid"]))
    _write_state(transaction["pins_before"])
    m._fallback_reload(host, transaction["runtime"])
    _check_runtime_rules(host, original)


def apply(host, policy, args):
    plan, raw, candidate, transaction = _plan(host, policy, args)
    m._require(args["revision"] == plan["revision"], "WireGuard VPN exit preview is stale")
    if raw == candidate and transaction["pins_before"] == transaction["pins_after"]:
        return {"token": "", "changed": False}
    with tempfile.TemporaryDirectory(prefix=".nx-wg-exit-", dir=host.config.parent) as directory:
        staged = Path(directory) / "config.yaml"
        m._write(staged, candidate)
        m._validate_config(host.binary, staged, host.home)
    m._require(_plan(host, policy, args)[0]["revision"] == plan["revision"], "WireGuard VPN exit preview is stale")
    m._adopted_save_config(raw)
    transaction["token"] = secrets.token_hex(16)
    m._store_transaction(transaction, begin=True)
    try:
        m._write(host.config, candidate, transaction["mode"], (transaction["uid"], transaction["gid"]))
        _write_state(transaction["pins_after"])
        m._fallback_reload(host, transaction["runtime"])
        _check_runtime_rules(host, candidate)
    except (OSError, ValueError) as error:
        try:
            restore(host, transaction)
            m._finish_transaction(transaction, "rolled_back")
        except (OSError, ValueError) as restore_error:
            raise m.MihomoRecoveryError("WireGuard VPN exit change needs recovery", transaction["token"]) from restore_error
        raise ValueError("WireGuard VPN exit change failed; previous settings restored") from error
    m._finish_transaction(transaction, "applied")
    return {"token": transaction["token"], "changed": True}
