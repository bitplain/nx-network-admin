"""Transfer the managed Mihomo profile to a fresh cluster node."""

from __future__ import annotations

import base64
import hmac
import json
from pathlib import Path
import tempfile
import time

if __package__:
    from . import cluster, cluster_wg, mihomo, wireguard
else:
    import cluster
    import cluster_wg
    import mihomo
    import wireguard


STATE = Path("/var/lib/nx-network-agent/cluster-mihomo")
MAX_ENVELOPE_TEXT = 3 * 1024 * 1024 - 4096
MAX_PROFILE = MAX_ENVELOPE_TEXT // 4 * 3 - 4096
MAX_KEY_AGE = 900
FORMAT = 1


def require(condition, message):
    if not condition:
        raise cluster.ClusterError(message)


def crypt(*args, data=None):
    try:
        return cluster_wg.crypto(*args, data=data)
    except cluster.ClusterError:
        raise cluster.ClusterError("Could not verify the encrypted Mihomo transfer") from None


def record(path, value):
    cluster.write_file(path / "state.json", json.dumps(value, sort_keys=True).encode(), exclusive=False)


def load(token):
    cluster.validate_token(token)
    path = STATE / token
    if not cluster.exists(path):
        return path, None
    wireguard._private_dir(STATE)
    wireguard._private_dir(path)
    raw = cluster.read_file(path / "state.json", private=True)
    require(raw is not None, "The Mihomo transfer receipt is incomplete")
    return path, json.loads(raw)


def ensure_idle(token=None):
    raw = cluster.read_file(mihomo.STATE_DIR / "pending", private=True)
    require(raw is None or (token is not None and raw == token.encode("ascii")),
            "Another Mihomo operation needs recovery")


def read_profile(*, check_runtime=False):
    manifest = mihomo._owned_manifest()
    if manifest is None:
        return None
    ensure_idle()
    mihomo._validate_managed_installation(manifest)
    state = mihomo._subscription_state()
    mihomo._check_subscription_files(state)
    rules = mihomo._provider_rules(mihomo._read(mihomo.MANAGED_PROVIDER)[0])
    require(mihomo._rules(rules) == rules, "The managed Mihomo rule list is not canonical")
    subscriptions = {
        name: {"url": spec["url"], "payload": base64.b64encode(mihomo._read_subscription_payload(spec)).decode("ascii")}
        for name, spec in state["subscriptions"].items()
    }
    if check_runtime:
        mihomo._installed_health(mihomo._subscription_group(state))
        mihomo._subscription_exits(state, strict=True)
    profile = {"format": FORMAT, "version": mihomo.RELEASE, "route": state["route"],
               "rules": rules, "subscriptions": subscriptions}
    if "failover_order" in state:
        profile["failover_order"] = state["failover_order"]
    return profile


def profile_info(profile):
    return {"rules": len(profile["rules"]), "subscriptions": len(profile["subscriptions"]), "route": profile["route"]}


def encoded_profile(profile):
    payload = mihomo._json_bytes(profile)
    require(0 < len(payload) <= MAX_PROFILE, "The managed Mihomo profile exceeds the transfer limit")
    return payload


def inspect_source():
    profile = read_profile()
    if profile is None:
        return {"source_ready": False}
    return {"source_ready": True, "revision": mihomo._digest(encoded_profile(profile)), **profile_info(profile)}


def fresh(policy):
    ensure_idle()
    host = mihomo._Host(policy)
    require(not host.managed and not cluster.exists(mihomo.STATE_DIR / "subscriptions.json")
            and not cluster.exists(mihomo.STATE_DIR / "subscription.key")
            and not cluster.exists(mihomo._subscription_dropin().parent),
            "Mihomo transfer requires a fresh standby")
    plan = mihomo._plan_install(host)
    dropins = mihomo._systemctl("show", "--property=DropInPaths", "--value", "mihomo.service", check=False)
    require(not dropins.stdout.strip(), "Existing Mihomo systemd overrides were detected")
    for comm in Path("/proc").glob("[0-9]*/comm"):
        try:
            require(comm.read_bytes().strip() != b"mihomo", "An existing Mihomo process was detected")
        except (FileNotFoundError, ProcessLookupError):
            continue
    return host, plan


def prepare(token, policy):
    path, receipt = load(token)
    if receipt is not None:
        if receipt["phase"] == "pending" and time.time() - receipt["created"] <= MAX_KEY_AGE:
            cert = cluster.read_file(path / "certificate.pem", private=True)
            if cert is not None:
                return {"certificate": cert.decode("ascii")}
        raise cluster.ClusterError("The one-time Mihomo transfer code is no longer available")
    fresh(policy)
    require(not cluster.exists(mihomo._transaction_path(token)), "The Mihomo transfer code was already used")
    STATE.mkdir(mode=0o700, exist_ok=True)
    wireguard._private_dir(STATE)
    path.mkdir(mode=0o700)
    try:
        record(path, {"phase": "pending", "created": int(time.time())})
        crypt("req", "-x509", "-newkey", "rsa:2048", "-sha256", "-nodes", "-days", "1",
              "-subj", "/CN=nx-network-mihomo-standby", "-keyout", str(path / "private.pem"),
              "-out", str(path / "certificate.pem"))
        cert = cluster.read_file(path / "certificate.pem", private=True)
        require(cert is not None and cluster_wg.PEM.fullmatch(cert), "Could not issue the standby transfer certificate")
        return {"certificate": cert.decode("ascii")}
    except (ValueError, OSError):
        cluster_wg.erase(path)
        raise


def seal(certificate, revision):
    require(isinstance(certificate, str) and certificate.isascii(), "Expected a standby transfer certificate")
    certificate = certificate.encode("ascii")
    require(cluster_wg.PEM.fullmatch(certificate), "Expected a standby transfer certificate")
    require(isinstance(revision, str) and mihomo.DIGEST_PATTERN.fullmatch(revision), "Invalid Mihomo transfer revision")
    profile = read_profile(check_runtime=True)
    require(profile is not None, "The source has no addon-managed Mihomo profile")
    payload = encoded_profile(profile)
    require(hmac.compare_digest(mihomo._digest(payload), revision), "Mihomo changed after cluster preview")
    with tempfile.TemporaryDirectory(prefix=".nx-mihomo-seal.", dir=mihomo.STATE_DIR) as private:
        cert = Path(private) / "certificate.pem"
        cluster.write_file(cert, certificate)
        ciphertext = crypt("cms", "-encrypt", "-binary", "-aes-256-gcm", "-outform", "DER",
                           "-recip", str(cert), "-keyopt", "rsa_padding_mode:oaep",
                           "-keyopt", "rsa_oaep_md:sha256", data=payload)
    envelope = base64.b64encode(ciphertext).decode("ascii")
    require(len(envelope) <= MAX_ENVELOPE_TEXT, "The encrypted Mihomo transfer exceeds the size limit")
    return {"envelope": envelope}


def unique_fields(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), "The Mihomo profile contains duplicate fields")
    return result


def decode_profile(raw):
    require(0 < len(raw) <= MAX_PROFILE, "The Mihomo profile exceeds the transfer limit")
    profile = json.loads(raw, object_pairs_hook=unique_fields)
    fields = {"format", "version", "route", "rules", "subscriptions"}
    require(isinstance(profile, dict) and fields <= set(profile) <= fields | {"failover_order"}
            and type(profile["format"]) is int and profile["format"] == FORMAT
            and profile["version"] == mihomo.RELEASE and profile["route"] in ("direct", "vpn"),
            "Unsupported Mihomo transfer profile")
    require(mihomo._rules(profile["rules"]) == profile["rules"], "The managed Mihomo rule list is not canonical")
    entries = profile["subscriptions"]
    require(isinstance(entries, dict) and len(entries) <= mihomo.SUBSCRIPTION_LIMIT
            and (entries or profile["route"] == "direct"), "Invalid Mihomo transfer subscriptions")
    payloads = {}
    state = {"route": profile["route"], "subscriptions": {}}
    for name, entry in entries.items():
        require(mihomo.NAME_PATTERN.fullmatch(name) and isinstance(entry, dict) and set(entry) == {"url", "payload"},
                "Invalid Mihomo transfer subscription")
        url = entry["url"]
        mihomo._subscription_url(url)
        require(isinstance(entry["payload"], str)
                and len(entry["payload"]) <= ((mihomo.SUBSCRIPTION_BYTES + 2) // 3) * 4,
                "Invalid Mihomo subscription payload")
        try:
            body = base64.b64decode(entry["payload"], validate=True)
        except ValueError:
            raise cluster.ClusterError("Invalid Mihomo subscription payload") from None
        require(0 < len(body) <= mihomo.SUBSCRIPTION_BYTES, "Invalid Mihomo subscription payload")
        digest = mihomo._digest(body)
        payloads[digest] = body
        state["subscriptions"][name] = {"url": url, "digest": digest}
    if "failover_order" in profile:
        state["failover_order"] = profile["failover_order"]
        mihomo._validate_failover_order(state)
    require(encoded_profile(profile) == raw, "Unexpected Mihomo transfer encoding")
    return profile, state, payloads


def profile_paths(state):
    files = mihomo._subscription_files(state)
    files[mihomo.STATE_DIR / "subscriptions.json"] = (
        mihomo._json_bytes(state) if state["subscriptions"] else None
    )
    return files


def file_digest(path, *, private=False, limit=mihomo.FILE_LIMIT):
    try:
        return mihomo._digest(mihomo._read(path, limit=limit, private=private)[0])
    except FileNotFoundError:
        return None


def import_profile(token, envelope, policy):
    path, receipt = load(token)
    require(receipt is not None and receipt["phase"] == "pending" and time.time() - receipt["created"] <= MAX_KEY_AGE,
            "The one-time Mihomo transfer code is no longer valid")
    require(isinstance(envelope, str) and 0 < len(envelope) <= MAX_ENVELOPE_TEXT,
            "The encrypted Mihomo profile exceeds the transfer limit")
    try:
        ciphertext = base64.b64decode(envelope, validate=True)
    except ValueError:
        raise cluster.ClusterError("Invalid encrypted Mihomo profile") from None
    raw = crypt("cms", "-decrypt", "-binary", "-inform", "DER", "-inkey", str(path / "private.pem"),
                "-recip", str(path / "certificate.pem"), data=ciphertext)
    profile, state, payloads = decode_profile(raw)
    with mihomo._locked():
        host, plan = fresh(policy)
        files = profile_paths(state)
        rules = mihomo._provider_bytes(profile["rules"])
        receipt.update({
            "phase": "installing",
            "rules": mihomo._digest(rules),
            "files": {p.name: mihomo._digest(body) if body is not None else None for p, body in files.items()},
            "payloads": [digest for digest in payloads if not cluster.exists(mihomo._subscription_payload(digest))],
        })
        record(path, receipt)
        try:
            mihomo._apply_install(host, {"revision": plan["revision"]}, token=token)
            receipt["phase"] = "profile"
            record(path, receipt)
            for body in payloads.values():
                mihomo._store_subscription_payload(body)
            mihomo._validate_subscription_candidate(state)
            mihomo._write(mihomo.MANAGED_PROVIDER, rules, mode=0o644)
            mihomo._activate_subscriptions(state)
            require(mihomo._digest(encoded_profile(read_profile(check_runtime=True))) == mihomo._digest(raw),
                    "Active Mihomo configuration differs from the imported profile")
            receipt["phase"] = "committed"
            record(path, receipt)
            cluster_wg.erase_transfer_key(path)
        except (ValueError, OSError, RuntimeError):
            try:
                revert(path, token, receipt, policy)
            except (ValueError, OSError, RuntimeError):
                raise RuntimeError("Mihomo transfer rollback needs recovery") from None
            raise cluster.ClusterError("Mihomo transfer failed; standby changes were rolled back") from None
    return {"imported": True, **profile_info(profile)}


def verify_owned_profile(receipt, transaction):
    generated = profile_paths(mihomo._empty_subscriptions())
    require({p.name for p in generated} == set(receipt["files"]), "Unexpected Mihomo transfer receipt")
    require(mihomo._owned_manifest() == {"version": mihomo.RELEASE, "files": transaction["files"]},
            "Managed Mihomo ownership changed after the transfer")
    for name, path in mihomo._install_paths().items():
        if name == "provider":
            require(file_digest(path) in {receipt["rules"], transaction["files"][name]},
                    "Managed Mihomo rules changed after the transfer")
        else:
            require(mihomo._installed_hash(path) == transaction["files"][name],
                    "Managed Mihomo installation changed after the transfer")
    for path in generated:
        require(file_digest(path, private=path.parent == mihomo.STATE_DIR) in {None, receipt["files"][path.name]},
                "Managed Mihomo subscription files changed after the transfer")
    dropin = mihomo._subscription_dropin()
    if cluster.exists(dropin.parent):
        require(dropin.parent.is_dir() and not dropin.parent.is_symlink()
                and all(child == dropin for child in dropin.parent.iterdir()),
                "Mihomo systemd overrides changed after the transfer")
    for digest in receipt["payloads"]:
        require(file_digest(mihomo._subscription_payload(digest), private=True,
                            limit=mihomo.SUBSCRIPTION_BYTES) in {None, digest},
                "Managed Mihomo subscription payload changed after the transfer")
    return generated


def revert(path, token, receipt, policy):
    ensure_idle(token)
    if receipt["phase"] != "pending":
        if not cluster.exists(mihomo._transaction_path(token)):
            # The pinned asset download can fail before Mihomo records an install.
            require(receipt["phase"] == "installing", "The Mihomo installation receipt is unavailable")
            fresh(policy)
        else:
            transaction = mihomo._read_transaction(token)
            require(transaction["kind"] == "install" and transaction["token"] == token
                    and transaction["version"] == mihomo.RELEASE, "Unexpected Mihomo installation receipt")
            if transaction["status"] == "applied":
                generated = verify_owned_profile(receipt, transaction)
                original, mode = mihomo._install_content()[mihomo.MANAGED_PROVIDER]
                require(mihomo._digest(original) == transaction["files"]["provider"],
                        "The original Mihomo rule list differs from the installation receipt")
                for generated_path in generated:
                    generated_path.unlink(missing_ok=True)
                dropin_directory = mihomo._subscription_dropin().parent
                if cluster.exists(dropin_directory):
                    dropin_directory.rmdir()
                for digest in receipt["payloads"]:
                    mihomo._subscription_payload(digest).unlink(missing_ok=True)
                mihomo._write(mihomo.MANAGED_PROVIDER, original, mode=mode)
                mihomo._rollback(mihomo._Host(policy), {"token": token})
            elif transaction["status"] in ("pending", "reverting"):
                mihomo._restore_install(transaction, pending=True)
                mihomo._finish_transaction(transaction, "rolled_back")
            else:
                require(transaction["status"] == "rolled_back", "Unexpected Mihomo installation state")
    cluster_wg.erase(path)


def rollback(token, policy):
    path, receipt = load(token)
    if receipt is not None:
        with mihomo._locked():
            revert(path, token, receipt, policy)
    return {"rolled_back": True}


def handle(op, args, policy, *, local):
    if op == "cluster.mihomo.inspect":
        return inspect_source()
    if op == "cluster.mihomo.seal":
        require(local, "Only the local controller host can seal a Mihomo profile")
        return seal(args["certificate"], args["revision"])
    policy = mihomo._object(policy.get("mihomo", {}))
    if op == "cluster.mihomo.prepare":
        return prepare(args["token"], policy)
    if op == "cluster.mihomo.import":
        return import_profile(args["token"], args["envelope"], policy)
    if op == "cluster.mihomo.rollback":
        return rollback(args["token"], policy)
    raise cluster.ClusterError("Unknown Mihomo cluster operation")
