#!/usr/bin/python3
"""Root-owned, single-request RPC entry point for local sudo and forced SSH."""

import fcntl
import json
import os
import pwd
import ipaddress
import stat
import sys
from pathlib import Path

POLICY = Path("/etc/nx-network-agent/policy.json")
STATE = Path("/var/lib/nx-network-agent")
OBSERVER_STATUS = Path("/var/lib/nx-network-observer/status.json")
MODULES = Path("/usr/local/lib/nx-network-agent")
MAX_REQUEST = 65536
MAX_TRANSFER_REQUEST = 3 * 1024 * 1024 + 65536
MAX_UPDATE_REQUEST = ((40 * 1024 * 1024 + 2) // 3) * 4 + 8192

METHODS = {
    "wg.inventory": (set(), set()),
    "wg.peer.preview": ({"interface", "name", "public_key", "allowed_ips"}, set()),
    "wg.peer.apply": ({"interface", "name", "public_key", "allowed_ips", "revision"}, set()),
    "wg.revoke.preview": ({"interface", "public_key"}, set()),
    "wg.revoke.apply": ({"interface", "public_key", "revision"}, set()),
    "wg.interface.preview": ({"interface", "addresses", "port"}, set()),
    "wg.interface.apply": ({"interface", "addresses", "port", "revision"}, set()),
    "wg.rollback": ({"token"}, set()),
    "gateway.inventory": (set(), set()),
    "gateway.preview": ({"interface"}, {"dns_mode", "lan_address"}),
    "gateway.apply": ({"interface", "revision"}, {"token", "dns_mode", "lan_address"}),
    "gateway.rollback": ({"token"}, set()),
    "bootstrap.apply": ({"deployment"}, {"endpoint"}),
    "mihomo.inventory": (set(), set()),
    "mihomo.install.preview": (set(), set()),
    "mihomo.install.apply": ({"revision"}, set()),
    "mihomo.rules.preview": ({"provider", "rules"}, set()),
    "mihomo.rules.apply": ({"provider", "rules", "revision"}, set()),
    "mihomo.domain.preview": ({"provider", "domain", "domain_type"}, set()),
    "mihomo.domain.apply": ({"provider", "domain", "domain_type", "revision"}, set()),
    "mihomo.provider.preview": ({"provider", "group"}, {"domain", "domain_type", "fake_ip"}),
    "mihomo.provider.apply": ({"provider", "group", "revision"}, {"domain", "domain_type", "fake_ip"}),
    "mihomo.peer_exit.preview": ({"interface", "public_key", "exit"}, set()),
    "mihomo.peer_exit.apply": ({"interface", "public_key", "exit", "revision"}, set()),
    "mihomo.fallback.preview": ({"group", "members"}, set()),
    "mihomo.fallback.apply": ({"group", "members", "revision"}, set()),
    "mihomo.subscription.preview": ({"action"}, {"name", "url", "route", "group", "exit", "automatic"}),
    "mihomo.subscription.apply": ({"action", "revision"}, {"name", "url", "route", "group", "exit", "automatic"}),
    "mihomo.rollback": ({"token"}, set()),
    "mihomo.probe": ({"provider", "domain"}, set()),
    "observer.inventory": (set(), set()),
    "cluster.inspect": ({"interface", "vip", "address", "peer_address"}, set()),
    "cluster.apply": ({"interface", "vip", "address", "peer_address", "primary", "vrid", "revision", "token"}, set()),
    "cluster.activate": ({"token"}, set()),
    "cluster.rollback": ({"token"}, set()),
    "cluster.wg.prepare": ({"interface", "token"}, set()),
    "cluster.wg.seal": ({"interface", "certificate"}, set()),
    "cluster.wg.import": ({"interface", "token", "envelope"}, set()),
    "cluster.wg.rollback": ({"interface", "token"}, set()),
    "cluster.mihomo.inspect": (set(), set()),
    "cluster.mihomo.prepare": ({"token"}, set()),
    "cluster.mihomo.seal": ({"certificate", "revision"}, set()),
    "cluster.mihomo.import": ({"token", "envelope"}, set()),
    "cluster.mihomo.rollback": ({"token"}, set()),
    "cluster.ha.install": ({"token", "vip", "primary", "standby", "port", "interface", "primary_leaf",
                            "standby_leaf", "vip_cert", "vip_key", "peer_public"}, {"fakeip_token", "adopt"}),
    "cluster.ha.activate": ({"token"}, set()),
    "cluster.ha.rollback": ({"token"}, set()),
    "cluster.update.install": ({"version", "archive"}, set()),
    "cluster.jobs.list": (set(), set()),
    "cluster.jobs.get": ({"id"}, set()),
    "cluster.jobs.begin": ({"row", "attempt"}, set()),
    "cluster.jobs.save": ({"row", "attempt"}, set()),
    "cluster.jobs.reconcile": ({"id", "verified", "note"}, set()),
}


def policy():
    with POLICY.open("rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
            raise ValueError("host policy must be a root-only file")
        raw = stream.read(MAX_REQUEST + 1)
    if len(raw) > MAX_REQUEST:
        raise ValueError("host policy is too large")
    result = json.loads(raw)
    if not isinstance(result, dict):
        raise ValueError("invalid host policy")
    return result


def validate(raw):
    if len(raw) > MAX_UPDATE_REQUEST:
        raise ValueError("request is too large")
    req = json.loads(raw)
    if not isinstance(req, dict) or set(req) != {"version", "op", "args"} or type(req["version"]) is not int or req["version"] != 1:
        raise ValueError("invalid request")
    op = req["op"]
    args = req["args"]
    if not isinstance(op, str) or op not in METHODS or not isinstance(args, dict):
        raise ValueError("operation is not supported")
    limit = (MAX_UPDATE_REQUEST if op == "cluster.update.install" else
             MAX_TRANSFER_REQUEST if op == "cluster.mihomo.import" else MAX_REQUEST)
    if len(raw) > limit:
        raise ValueError("request is too large")
    required, optional = METHODS[op]
    if not required <= args.keys() or not args.keys() <= required | optional:
        raise ValueError("invalid operation arguments")
    return op, args


def write_allowed(rules, subsystem):
    if rules.get("writes_enabled") is not True:
        return False
    scopes = rules.get("write_scopes")
    if scopes is None:
        return True
    if not isinstance(scopes, list) or any(scope not in ("wireguard", "mihomo") for scope in scopes):
        raise ValueError("invalid host write scopes")
    return ("wireguard" if subsystem == "wg" else "mihomo") in scopes


def observer_status():
    """Only pass known observer fields across the privileged RPC boundary."""
    try:
        owner = pwd.getpwnam("nx-network-observer").pw_uid
        parent = OBSERVER_STATUS.parent.lstat()
        if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != owner or parent.st_mode & 0o077:
            raise ValueError("invalid observer state directory")
        fd = os.open(OBSERVER_STATUS, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != owner or info.st_mode & 0o077:
                raise ValueError("invalid observer status file")
            raw = stream.read(262145)
        if len(raw) > 262144:
            raise ValueError("observer status is too large")
        data = json.loads(raw)
        if not isinstance(data, dict) or data.get("vip_owner") not in ("local", "not_local", "unknown"):
            raise ValueError("invalid observer status")

        def safe(value, limit):
            return value if isinstance(value, str) and len(value) <= limit else ""

        def items(value, limit):
            return [item for item in value[:limit] if isinstance(item, dict)] if isinstance(value, list) else []

        exits = []
        for item in items(data.get("exits"), 128):
            name = safe(item.get("name"), 160)
            status = item.get("status")
            if not name or status not in ("up", "down", "unknown"):
                continue
            row = {"name": name, "status": status, "checked_at": safe(item.get("checked_at"), 64)}
            delay = item.get("delay_ms")
            if type(delay) is int and 0 <= delay <= 60000:
                row["delay_ms"] = delay
            exits.append(row)
        events = []
        for item in items(data.get("events"), 80):
            fields = {"id": 96, "kind": 40, "message": 512, "at": 64, "delivery": 16}
            row = {key: val for key, limit in fields.items() if (val := safe(item.get(key), limit))}
            if all(key in row for key in ("id", "kind", "message", "at")):
                events.append(row)

        vip = safe(data.get("vip"), 64)
        if vip:
            ipaddress.ip_address(vip)
        return {
            "node": safe(data.get("node"), 96),
            "vip": vip,
            "vip_owner": data["vip_owner"],
            "checked_at": safe(data.get("checked_at"), 64),
            "exits": exits,
            "events": events,
        }
    except (FileNotFoundError, KeyError):
        raise ValueError("Observer is not running on this host") from None
    except (OSError, TypeError, ValueError):
        raise ValueError("Observer status is unavailable") from None


def execute(op, args, rules):
    mutates = op.endswith(".apply") or op.endswith(".rollback")
    subsystem = op.partition(".")[0]
    if subsystem == "bootstrap":
        if (os.environ.get("SSH_ORIGINAL_COMMAND") or os.environ.get("SUDO_USER") in ("nx-network-admin", "nx-network-rpc")
                or rules.get("bootstrap", {}).get("allow_setup") is not True):
            raise ValueError("Initial gateway setup requires the local root installer")
        from bootstrap import handle
        return handle(op, args, rules)
    if subsystem == "cluster":
        cluster = rules.get("cluster", {})
        if not isinstance(cluster, dict):
            raise ValueError("invalid cluster host policy")
        if op.startswith("cluster.jobs."):
            from cluster_jobs import handle
            return handle(op, args, rules)
        if op == "cluster.update.install":
            if (os.environ.get("SSH_ORIGINAL_COMMAND") != "nx-network-agent-v1"
                    or os.environ.get("SUDO_USER") != "nx-network-rpc"):
                raise ValueError("Replica update requires its restricted SSH account")
            from cluster_update import handle
            return handle(op, args, rules, local=False)
        writable = rules.get("writes_enabled") is True and cluster.get("allow_create") is True
        adoption = op.startswith("cluster.ha.") and cluster.get("allow_adopt") is True
        if op not in ("cluster.inspect", "cluster.mihomo.inspect") and not (writable or adoption):
            raise ValueError("host policy does not permit configuring HA")
        local = (os.environ.get("SUDO_USER", "root") in ("root", "nx-network-admin")
                 and not os.environ.get("SSH_ORIGINAL_COMMAND"))
        if op.startswith("cluster.ha."):
            if op == "cluster.ha.install" and not local:
                raise ValueError("HA gateway installation requires the local controller")
            from cluster_ha import handle
            return handle(op, args, rules, local=local)
        if op.startswith("cluster.mihomo."):
            from cluster_mihomo import handle
            return handle(op, args, rules, local=local)
        if op.startswith("cluster.wg."):
            from cluster_wg import handle
            return handle(op, args, rules.get("wg", {}), local=local)
        from cluster import handle
        return handle(op, args, writable=writable)
    if subsystem == "gateway":
        if op != "gateway.inventory" and not write_allowed(rules, "wg"):
            raise ValueError("host policy permits read-only WireGuard operations")
        from gateway import handle
        result = handle(op, args, rules)
        if op == "gateway.inventory":
            from bootstrap import public_defaults
            defaults = public_defaults()
            if defaults:
                result["bootstrap"] = defaults
        return result
    if mutates and not write_allowed(rules, subsystem):
        raise ValueError("host policy permits read-only operations for this subsystem")
    if subsystem == "wg":
        from wireguard import handle
    else:
        from mihomo import handle
        if op == "mihomo.inventory" or op.startswith("mihomo.peer_exit."):
            return handle(op, args, rules.get("mihomo", {}), wg_policy=rules.get("wg", {}),
                          peer_routes_write=write_allowed(rules, "mihomo"))
    return handle(op, args, rules.get(subsystem, {}))


def main():
    if os.geteuid() != 0 or len(sys.argv) != 1:
        return {"ok": False, "error": "root helper is required"}
    original = os.environ.get("SSH_ORIGINAL_COMMAND", "")
    if original not in ("", "nx-network-agent-v1"):
        return {"ok": False, "error": "invalid SSH command"}
    os.umask(0o077)
    os.environ.pop("PYTHONPATH", None)
    os.environ["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin"
    os.environ["LC_ALL"] = "C"
    sys.path.insert(0, str(MODULES))
    op = ""
    try:
        op, args = validate(sys.stdin.buffer.read(MAX_UPDATE_REQUEST + 1))
        rules = policy()
        if op == "observer.inventory":
            return {"ok": True, "result": observer_status()}
        STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
        state_stat = STATE.lstat()
        if not stat.S_ISDIR(state_stat.st_mode) or state_stat.st_uid != 0 or state_stat.st_mode & 0o077:
            raise ValueError("host state directory is not private")
        with (STATE / ".lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            result = execute(op, args, rules)
        return {"ok": True, "result": result}
    except (ValueError, PermissionError) as exc:
        if isinstance(exc, json.JSONDecodeError):
            return {"ok": False, "error": "invalid JSON request or policy"}
        outcome = {"ok": False, "error": str(exc)[:300]}
        if getattr(exc, "uncertain", False) or (isinstance(exc, PermissionError)
                and op.endswith((".apply", ".rollback"))):
            outcome["uncertain"] = True
            if getattr(exc, "recovery_token", None):
                outcome["recovery_token"] = exc.recovery_token
        return outcome
    except Exception as exc:
        outcome = {"ok": False, "uncertain": True, "error": "host operation failed"}
        if getattr(exc, "recovery_token", None):
            outcome["recovery_token"] = exc.recovery_token
        return outcome


if __name__ == "__main__":
    print(json.dumps(main(), ensure_ascii=False, separators=(",", ":")))
