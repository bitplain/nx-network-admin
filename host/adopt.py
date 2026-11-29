"""Read-only enrollment of a preexisting, independently managed Mihomo service."""

from collections import Counter, defaultdict
import hmac
import re

if __package__:
    from . import mihomo
else:
    import mihomo


def _controller(config, secret_path):
    listen = config.get("external-controller")
    match = re.fullmatch(r"(127\.0\.0\.1|0\.0\.0\.0|\[::\]|\[::1\]|):([0-9]{1,5})", listen or "") \
        if isinstance(listen, str) else None
    if not match or not 1 <= int(match[2]) <= 65535:
        raise ValueError("Adoption requires an HTTP controller reachable on loopback")
    address = "[::1]" if match[1].startswith("[") else "127.0.0.1"
    controller = {"address": f"{address}:{int(match[2])}", "secret_file": str(secret_path)}
    for key in ("mixed-port", "port"):
        port = config.get(key)
        if type(port) is int and 1 <= port <= 65535:
            controller["proxy_port"] = port
            break
    secret = mihomo._read(secret_path, limit=4096, private=True)[0].strip()
    configured = config.get("secret")
    if (not secret or not all(33 <= char < 127 for char in secret)
            or not isinstance(configured, str) or not hmac.compare_digest(configured.encode(), secret)):
        raise ValueError("The root-only controller secret must match the Mihomo configuration")
    return mihomo._controller_policy(controller)


def _configured_groups(config):
    groups = defaultdict(set)
    rules = config.get("rules", [])
    if not isinstance(rules, list):
        raise ValueError("Invalid Mihomo routing rules")
    for rule in rules:
        if isinstance(rule, str):
            kind, *args = (part.strip() for part in rule.split(","))
            if kind == "RULE-SET" and len(args) >= 2:
                groups[args[0]].add(args[1])
    return groups


def _runtime_groups(rules):
    groups = defaultdict(set)
    if not isinstance(rules, list):
        raise ValueError("Invalid Mihomo runtime routes")
    for rule in rules:
        if not isinstance(rule, dict) or rule.get("type") != "RuleSet":
            continue
        name, target, extra = rule.get("payload"), rule.get("proxy"), rule.get("extra") or {}
        if (isinstance(name, str) and isinstance(target, str)
                and isinstance(extra, dict) and not extra.get("disabled")):
            groups[name].add(target)
    return groups


def _providers(config, config_path, binary, controller):
    home = config_path.parent
    configured = mihomo._object(config.get("rule-providers", {}))
    configured_groups = _configured_groups(config)
    runtime = mihomo._object(mihomo._controller_request(
        controller, "GET", "/providers/rules").get("providers"))
    runtime_groups = _runtime_groups(mihomo._controller_request(controller, "GET", "/rules").get("rules"))
    approved = {}
    for name, entry in configured.items():
        groups = configured_groups[name]
        live = runtime.get(name)
        if (not isinstance(name, str) or not mihomo.NAME_PATTERN.fullmatch(name)
                or len(groups) != 1 or groups != runtime_groups[name] or not isinstance(entry, dict)
                or not isinstance(entry.get("path"), str) or not isinstance(live, dict)
                or live.get("vehicleType") != "File" or live.get("behavior") != "Classical"):
            continue
        group = next(iter(groups))
        if not mihomo.GROUP_PATTERN.fullmatch(group):
            continue
        path = home / entry["path"]
        if not path.is_relative_to(home) or path in (config_path, binary):
            continue
        spec = {"path": path, "group": group}
        try:
            mihomo._validate_wiring(config, home, name, spec)
            content, _ = mihomo._read(path)
            if live.get("ruleCount") != len(mihomo._provider_rules(content)):
                continue
        except (OSError, ValueError):
            continue
        approved[name] = {"path": str(path), "group": group}
    path_counts = Counter(spec["path"] for spec in approved.values())
    return {name: spec for name, spec in approved.items() if path_counts[spec["path"]] == 1}


def policy_for(config_path, secret_path, binary, *, wg0):
    config = mihomo._yaml_object(mihomo._read(config_path)[0])
    controller = _controller(config, secret_path)
    version = mihomo._controller_request(controller, "GET", "/version").get("version")
    if not isinstance(version, str) or not mihomo.VERSION_PATTERN.search(version):
        raise ValueError("The loopback controller did not identify itself as Mihomo")
    providers = _providers(config, config_path, binary, controller)
    return {
        "writes_enabled": False,
        "write_scopes": [],
        "wg": {"interfaces": ["wg0"] if wg0 else [], "allow_new_interfaces": False},
        "mihomo": {
            "allow_install": False,
            "binary": str(binary),
            "config": str(config_path),
            "home": str(config_path.parent),
            "controller": controller,
            "providers": providers,
        },
    }
