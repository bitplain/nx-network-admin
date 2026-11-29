"""Enroll a clean reserve node with an encrypted copy of an addon-created tunnel."""

from __future__ import annotations

import base64
import ipaddress
import json
from pathlib import Path
import re
import subprocess
import tempfile
import time

if __package__:
    from . import cluster, wireguard
else:
    import cluster
    import wireguard


STATE = Path("/var/lib/nx-network-agent/cluster-wireguard")
MAX_PROFILE = 12 * 1024
MAX_ENVELOPE = 24 * 1024
MAX_KEY_AGE = 900
PEM = re.compile(rb"-----BEGIN CERTIFICATE-----\n(?:[A-Za-z0-9+/=]{1,76}\n){1,48}-----END CERTIFICATE-----\n")


def crypto(*args, data=None):
    try:
        result = subprocess.run(
            ("openssl", *args), input=data, capture_output=True, check=True,
            timeout=15, env=cluster.SAFE_ENV,
        )
    except (OSError, subprocess.SubprocessError):
        raise cluster.ClusterError("Could not verify the encrypted WireGuard transfer") from None
    return result.stdout


def managed_name(value):
    name = wireguard._name(value)
    if not name.startswith(wireguard.MANAGED_PREFIX):
        raise cluster.ClusterError("Only addon-created wg-nx interfaces can be copied to an empty standby")
    return name


def slot(token):
    cluster.validate_token(token)
    return STATE / token


def journal(path):
    return path / "state.json"


def save(path, state):
    cluster.write_file(journal(path), json.dumps(state, sort_keys=True).encode(), exclusive=False)


def load(path, interface):
    if not cluster.exists(path):
        return None
    wireguard._private_dir(STATE)
    wireguard._private_dir(path)
    raw = cluster.read_file(journal(path), private=True)
    if raw is None:
        raise cluster.ClusterError("The WireGuard transfer receipt is incomplete")
    state = json.loads(raw)
    if state.get("interface") != interface:
        raise cluster.ClusterError("The WireGuard transfer belongs to a different interface")
    return state


def empty(interface):
    target = wireguard.CONFIG_DIR / f"{interface}.conf"
    if cluster.exists(target) or interface in wireguard._addresses() or interface in wireguard._runtime():
        raise cluster.ClusterError("The standby WireGuard interface already exists")
    wireguard._new_unit_available(interface)


def prepare(interface, token):
    path = slot(token)
    state = load(path, interface)
    if state is not None:
        if state["phase"] == "pending" and time.time() - state["created"] <= MAX_KEY_AGE:
            cert = cluster.read_file(path / "certificate.pem", private=True)
            if cert is not None:
                return {"certificate": cert.decode("ascii")}
        raise cluster.ClusterError("The one-time standby transfer code is no longer valid")
    empty(interface)
    STATE.mkdir(mode=0o700, exist_ok=True)
    wireguard._private_dir(STATE)
    path.mkdir(mode=0o700)
    try:
        save(path, {"interface": interface, "phase": "pending", "created": int(time.time())})
        crypto("req", "-x509", "-newkey", "rsa:2048", "-sha256", "-nodes", "-days", "1",
               "-subj", "/CN=nx-network-standby", "-keyout", str(path / "private.pem"),
               "-out", str(path / "certificate.pem"))
        cert = cluster.read_file(path / "certificate.pem", private=True)
        if cert is None or PEM.fullmatch(cert) is None:
            raise cluster.ClusterError("Could not issue the one-time standby transfer certificate")
    except (OSError, ValueError):
        erase(path)
        raise
    return {"certificate": cert.decode("ascii")}


def parse_profile(raw):
    """Accept only fields produced by the addon's WG interface/peer operations."""
    if not 1 <= len(raw) <= MAX_PROFILE:
        raise cluster.ClusterError("The WireGuard configuration exceeds the standby transfer limit")
    try:
        lines = raw.decode("utf-8").splitlines()
    except UnicodeError:
        raise cluster.ClusterError("The WireGuard transfer is not valid UTF-8") from None
    sections = []
    active = None
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line in ("[Interface]", "[Peer]"):
            active = {}
            sections.append((line, active))
            continue
        key, equal, value = line.partition("=")
        key, value = key.strip(), value.strip()
        if active is None or not equal or not value or key in active:
            raise cluster.ClusterError("The WireGuard configuration contains an unsupported field")
        active[key] = value
    if not sections or sections[0][0] != "[Interface]" or any(name != "[Peer]" for name, _ in sections[1:]):
        raise cluster.ClusterError("The WireGuard transfer must contain one Interface and its peers")
    interface = sections[0][1]
    if (set(interface) != {"Address", "ListenPort", "PrivateKey"}
            or not re.fullmatch(r"[0-9]{1,5}", interface["ListenPort"])):
        raise cluster.ClusterError("The WireGuard interface has settings that are outside the clone scope")
    addresses = wireguard._validate_interface_addresses([item.strip() for item in interface["Address"].split(",")])
    port = int(interface["ListenPort"])
    if not 1 <= port <= 65535:
        raise cluster.ClusterError("Invalid WireGuard listen port")
    private = wireguard._key(interface["PrivateKey"])
    public = wireguard._key(wireguard._run("wg", "pubkey", input_data=private + "\n"))
    peers = {}
    all_networks = []
    for _, peer in sections[1:]:
        if not {"PublicKey", "AllowedIPs"} <= peer.keys() <= {"PublicKey", "AllowedIPs", "PresharedKey"}:
            raise cluster.ClusterError("The WireGuard peer has settings outside the clone scope")
        key = wireguard._key(peer["PublicKey"])
        if key == public or key in peers:
            raise cluster.ClusterError("Repeated or invalid WireGuard peer key")
        psk = wireguard._key(peer["PresharedKey"]) if "PresharedKey" in peer else "(none)"
        networks = wireguard._requested_cidrs([item.strip() for item in peer["AllowedIPs"].split(",")], wireguard._network)
        for network in networks:
            if (not any(wireguard._inside(network, address.network) for address in addresses)
                    or any(address.ip in network for address in addresses)):
                raise cluster.ClusterError("The WireGuard transfer contains a route outside the tunnel")
        all_networks.extend(networks)
        peers[key] = psk, sorted(map(str, networks))
    wireguard._no_internal_overlap(all_networks)
    return {
        "addresses": sorted(map(str, addresses)), "port": port, "public": public,
        "peers": cluster.data_digest(sorted((key, *value) for key, value in peers.items())),
    }


def verified_live(interface, profile):
    if cluster.wg_facts(interface) != (profile["public"], profile["port"], profile["peers"]):
        return False
    return wireguard._managed_addresses(wireguard._addresses().get(interface, set())) == set(profile["addresses"])


def seal(interface, cert):
    if not isinstance(cert, str):
        raise cluster.ClusterError("Expected a valid standby transfer certificate")
    try:
        certificate = cert.encode("ascii")
    except UnicodeError:
        raise cluster.ClusterError("Expected a valid standby transfer certificate") from None
    if PEM.fullmatch(certificate) is None:
        raise cluster.ClusterError("Expected a valid standby transfer certificate")
    wireguard._check_config_dir()
    raw = cluster.read_file(wireguard.CONFIG_DIR / f"{interface}.conf", private=True)
    if raw is None:
        raise cluster.ClusterError("The addon-managed WireGuard configuration is missing")
    profile = parse_profile(raw)
    if not cluster.owns_wireguard(interface, profile["public"]) or not verified_live(interface, profile):
        raise cluster.ClusterError("Only a synchronized addon-created WireGuard interface can be cloned")
    with tempfile.TemporaryDirectory(prefix=".nx-wg-seal.", dir=wireguard.CONFIG_DIR) as temporary:
        target = Path(temporary) / "certificate.pem"
        cluster.write_file(target, certificate)
        envelope = crypto("cms", "-encrypt", "-binary", "-aes-256-gcm", "-outform", "DER",
                          "-recip", str(target), "-keyopt", "rsa_padding_mode:oaep",
                          "-keyopt", "rsa_oaep_md:sha256", data=raw)
    if len(envelope) > MAX_ENVELOPE:
        raise cluster.ClusterError("The encrypted WireGuard transfer is too large")
    return {"envelope": base64.b64encode(envelope).decode("ascii")}


def import_profile(interface, token, encrypted):
    path = slot(token)
    state = load(path, interface)
    if state is None or state["phase"] != "pending" or time.time() - state["created"] > MAX_KEY_AGE:
        raise cluster.ClusterError("The one-time standby transfer code is no longer valid")
    if not isinstance(encrypted, str) or len(encrypted) > MAX_ENVELOPE * 4 // 3:
        raise cluster.ClusterError("The encrypted WireGuard transfer is invalid")
    try:
        envelope = base64.b64decode(encrypted, validate=True)
    except ValueError:
        raise cluster.ClusterError("The encrypted WireGuard transfer is invalid") from None
    raw = crypto("cms", "-decrypt", "-binary", "-inform", "DER", "-inkey", str(path / "private.pem"),
                 "-recip", str(path / "certificate.pem"), data=envelope)
    profile = parse_profile(raw)
    empty(interface)
    wireguard._interface_preflight(
        {"interface": interface, "addresses": profile["addresses"], "port": profile["port"]},
        {"allow_new_interfaces": True},
    )
    wireguard.CONFIG_DIR.mkdir(mode=0o700, exist_ok=True)
    wireguard._check_config_dir()
    save(path, {**state, "phase": "staged", "profile": profile, "digest": cluster.digest(raw)})
    try:
        target = wireguard.CONFIG_DIR / f"{interface}.conf"
        wireguard._write_file(target, raw, exclusive=True)
        wireguard._run("systemctl", "enable", "--now", wireguard._unit(interface))
        if not verified_live(interface, profile):
            raise cluster.ClusterError("The imported WireGuard interface did not start with the expected profile")
        save(path, {**state, "phase": "committed", "profile": profile, "digest": cluster.digest(raw)})
        erase_transfer_key(path)
    except (OSError, ValueError):
        rollback(interface, token)
        raise cluster.ClusterError("WireGuard standby setup failed and was rolled back") from None
    return {"imported": True}


def erase_transfer_key(path):
    for name in ("private.pem", "certificate.pem"):
        (path / name).unlink(missing_ok=True)


def erase(path):
    erase_transfer_key(path)
    journal(path).unlink(missing_ok=True)
    path.rmdir()


def rollback(interface, token):
    path = slot(token)
    state = load(path, interface)
    if state is None:
        return {"rolled_back": True}
    if state["phase"] != "pending":
        target = wireguard.CONFIG_DIR / f"{interface}.conf"
        actual = cluster.read_file(target, private=True)
        profile = state["profile"]
        live = cluster.wg_facts(interface)
        if (actual is not None and cluster.digest(actual) != state["digest"]
                or live[0] and (actual is None or live != (profile["public"], profile["port"], profile["peers"]))):
            raise cluster.ClusterError("The imported WireGuard configuration changed outside the cluster wizard")
        if actual is not None:
            wireguard._run("systemctl", "disable", "--now", wireguard._unit(interface))
            if interface in wireguard._addresses() or interface in wireguard._runtime():
                raise cluster.ClusterError("Could not confirm removal of the imported WireGuard interface")
            target.unlink()
            wireguard._sync_dir(target.parent)
    erase(path)
    return {"rolled_back": True}


def handle(op, args, scope, *, local):
    interface = managed_name(args["interface"])
    if op == "cluster.wg.seal":
        if not local:
            raise cluster.ClusterError("Only the local controller host can seal a WireGuard profile")
        return seal(interface, args["certificate"])
    if not isinstance(scope, dict) or interface not in scope.get("interfaces", []):
        raise cluster.ClusterError("The standby WireGuard interface is not approved in the host policy")
    if op == "cluster.wg.prepare":
        return prepare(interface, args["token"])
    if op == "cluster.wg.import":
        return import_profile(interface, args["token"], args["envelope"])
    if op == "cluster.wg.rollback":
        return rollback(interface, args["token"])
    raise cluster.ClusterError("Unknown WireGuard cluster operation")
