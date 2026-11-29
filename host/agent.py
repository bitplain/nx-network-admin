#!/usr/bin/python3
"""Root-owned, single-request RPC entry point for local sudo and forced SSH."""

import fcntl
import json
import os
import stat
import sys
from pathlib import Path

POLICY = Path("/etc/nx-network-agent/policy.json")
STATE = Path("/var/lib/nx-network-agent")
MODULES = Path("/usr/local/lib/nx-network-agent")
MAX_REQUEST = 65536

METHODS = {
    "wg.inventory": (set(), set()),
    "wg.peer.preview": ({"interface", "name", "public_key", "allowed_ips"}, set()),
    "wg.peer.apply": ({"interface", "name", "public_key", "allowed_ips", "revision"}, set()),
    "wg.interface.preview": ({"interface", "addresses", "port"}, set()),
    "wg.interface.apply": ({"interface", "addresses", "port", "revision"}, set()),
    "wg.rollback": ({"token"}, set()),
    "mihomo.inventory": (set(), set()),
    "mihomo.install.preview": (set(), set()),
    "mihomo.install.apply": ({"revision"}, set()),
    "mihomo.rules.preview": ({"provider", "rules"}, set()),
    "mihomo.rules.apply": ({"provider", "rules", "revision"}, set()),
    "mihomo.subscription.preview": ({"action"}, {"name", "url", "route"}),
    "mihomo.subscription.apply": ({"action", "revision"}, {"name", "url", "route"}),
    "mihomo.rollback": ({"token"}, set()),
    "mihomo.probe": ({"provider", "domain"}, set()),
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
    if len(raw) > MAX_REQUEST:
        raise ValueError("request is too large")
    req = json.loads(raw)
    if not isinstance(req, dict) or set(req) != {"version", "op", "args"} or type(req["version"]) is not int or req["version"] != 1:
        raise ValueError("invalid request")
    op = req["op"]
    args = req["args"]
    if not isinstance(op, str) or op not in METHODS or not isinstance(args, dict):
        raise ValueError("operation is not supported")
    required, optional = METHODS[op]
    if not required <= args.keys() or not args.keys() <= required | optional:
        raise ValueError("invalid operation arguments")
    return op, args


def execute(op, args, rules):
    mutates = op.endswith(".apply") or op.endswith(".rollback")
    subsystem = op.partition(".")[0]
    if mutates and rules.get("writes_enabled") is not True:
        raise ValueError("host policy permits read-only operations")
    if subsystem == "wg":
        from wireguard import handle
    else:
        from mihomo import handle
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
    try:
        op, args = validate(sys.stdin.buffer.read(MAX_REQUEST + 1))
        rules = policy()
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
        return {"ok": False, "error": str(exc)[:300]}
    except Exception:
        return {"ok": False, "uncertain": True, "error": "host operation failed"}


if __name__ == "__main__":
    print(json.dumps(main(), ensure_ascii=False, separators=(",", ":")))
