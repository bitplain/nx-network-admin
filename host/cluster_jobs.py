"""Persistent serialization and rollback receipts for writes to an existing pair."""

import json
import os
import re
from pathlib import Path

try:
    from . import cluster
except ImportError:
    import cluster


STATE = Path("/var/lib/nx-network-agent/cluster-jobs.json")
ID = re.compile(r"[A-Z2-7]{26}")
HOST = re.compile(r"[a-z0-9][a-z0-9_-]{0,31}")
KINDS = {"wg.peer", "wg.revoke", "mihomo.rules", "mihomo.domain", "mihomo.provider", "mihomo.subscription", "mihomo.fallback", "mihomo.peer_exit"}
IN_PROGRESS = {"applying", "rolling_back"}
BLOCKED = {"unknown", "rollback_failed"}
STATUSES = IN_PROGRESS | BLOCKED | {"done", "failed", "rolled_back"}
PRIVATE_FIELDS = {"interface", "revisions", "receipts"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def valid_id(value):
    return isinstance(value, str) and ID.fullmatch(value)


def validate_row(row):
    strings = {"kind": 64, "status": 32, "created_at": 64, "summary": 512, "detail": 1024, "interface": 15}
    required = {"id", "kind", "status", "created_at", "summary", "rollbackable", "revisions"}
    require(isinstance(row, dict) and required <= row.keys() <= required | set(strings) | {"receipts"}
            and valid_id(row["id"]) and isinstance(row["rollbackable"], bool)
            and all(isinstance(row[key], str) and len(row[key]) <= limit for key, limit in strings.items() if key in row)
            and row["kind"] in KINDS and row["status"] in STATUSES, "invalid cluster journal row")
    revisions = row["revisions"]
    require(isinstance(revisions, dict) and len(revisions) == 2 and
            all(HOST.fullmatch(k) and isinstance(v, str) and 0 < len(v) <= 160 for k, v in revisions.items()),
            "invalid cluster journal revisions")
    receipts = row.get("receipts", [])
    require(isinstance(receipts, list) and len(receipts) <= len(revisions)
            and all(isinstance(r, dict) and set(r) == {"host", "token"} and isinstance(r["host"], str)
                    and r["host"] in revisions and isinstance(r["token"], str) and 0 < len(r["token"]) <= 128
                    for r in receipts), "invalid cluster journal receipt")
    require(len({r["host"] for r in receipts}) == len(receipts), "duplicate cluster journal receipt")


def identity(row):
    return {key: row.get(key) for key in ("id", "kind", "created_at", "summary", "revisions", "interface")}


def handle(op, args, rules):
    require(rules.get("writes_enabled") is True and rules.get("cluster", {}).get("allow_adopt") is True,
            "host policy does not permit the adopted cluster journal")
    raw = cluster.read_file(STATE, private=True)
    state = json.loads(raw) if raw is not None else {"attempt": "", "active": "", "jobs": {}}
    jobs = state["jobs"]
    if op == "cluster.jobs.list":
        return {"jobs": [{key: value for key, value in row.items() if key not in PRIVATE_FIELDS}
                         for row in jobs.values()]}
    if op == "cluster.jobs.get":
        require(valid_id(args["id"]), "invalid cluster job identifier")
        return {"row": jobs.get(args["id"])}
    if op == "cluster.jobs.reconcile":
        who = os.environ.get("SUDO_USER", "root")
        require(not os.environ.get("SSH_ORIGINAL_COMMAND") and who not in {"nx-network-admin", "nx-network-rpc"},
                "cluster journal reconciliation requires the local root operator")
        job_id, note = args["id"], args["note"]
        require(args["verified"] is True and valid_id(job_id) and state["active"] == job_id and job_id in jobs
                and isinstance(note, str) and 0 < len(note.strip()) <= 512
                and all(ch.isprintable() for ch in note),
                "verify both hosts and identify the unfinished operation")
        stopped = cluster.run("systemctl", "show", "-p", "ActiveState", "--value", "nx-network-admin.service")
        require(stopped.stdout.strip() in {"inactive", "failed"},
                "stop both addon controllers before reconciling the cluster journal")
        jobs[job_id] = {**jobs[job_id], "status": "resolved", "detail": note.strip(), "rollbackable": False}
        state["active"] = state["attempt"] = ""
        persist(state)
        return {"saved": True}
    row, attempt = args["row"], args["attempt"]
    validate_row(row)
    require(valid_id(attempt), "invalid cluster attempt identifier")
    job_id = row["id"]
    previous = jobs.get(job_id)
    if op == "cluster.jobs.begin":
        retry = (previous is not None and previous["status"] == "rollback_failed" and
                 state["active"] == job_id and state["attempt"] == "")
        require(not state["active"] or retry, "cluster journal has an unfinished operation; inspect its status before writing")
        new_apply = row["status"] == "applying" and previous is None
        known_rollback = (row["status"] == "rolling_back" and previous is not None and
                          previous["rollbackable"] and identity(row) == identity(previous) and
                          row.get("receipts", []) == previous.get("receipts", []))
        require(new_apply or known_rollback, "cluster job is stale or not rollbackable")
        state["active"], state["attempt"] = job_id, attempt
    elif op == "cluster.jobs.save":
        require(state["active"] == job_id and state["attempt"] == attempt and previous is not None and
                identity(row) == identity(previous), "cluster journal attempt changed")
        require(row["status"] not in IN_PROGRESS or row["status"] == previous["status"],
                "invalid cluster journal state transition")
        if row["status"] not in IN_PROGRESS:
            state["attempt"] = ""
            if row["status"] not in BLOCKED:
                state["active"] = ""
    else:
        raise ValueError("unknown cluster journal command")
    jobs[job_id] = row
    persist(state, extra=8192 if op == "cluster.jobs.begin" else 0)
    return {"saved": True}


def persist(state, *, extra=0):
    payload = json.dumps(state, ensure_ascii=False, separators=(",", ":")).encode()
    # Check the bound before acquiring a new operation, with space for both
    # receipts and the final outcome of all accepted operations.
    require(len(payload) <= cluster.MAX_CONFIG - extra, "cluster journal is full")
    cluster.write_file(STATE, payload, exclusive=False)
