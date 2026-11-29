"""Host-side operations for explicitly managed Mihomo rules and installation."""

import base64
import fcntl
import gzip
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import platform
import re
import secrets
import signal
import socket
import ssl
import stat
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request
from contextlib import contextmanager
from datetime import UTC, datetime
from io import BytesIO
from pathlib import Path

import yaml

STATE_DIR = Path("/var/lib/nx-network-agent/mihomo")
MANAGED_BINARY = Path("/usr/local/bin/mihomo")
MANAGED_CONFIG = Path("/etc/mihomo/config.yaml")
MANAGED_PROVIDER = Path("/etc/mihomo/rules/nx-network-admin.yaml")
MANAGED_UNIT = Path("/etc/systemd/system/mihomo.service")
MANAGED_RUNTIME = Path("/run/nx-managed-mihomo")
MANAGED_HOME = MANAGED_RUNTIME
MANAGED_NAME = "nx-network-admin"
MANAGED_PORT = 7890
GATEWAY_PORT = 17893
GATEWAY_DNS_PORT = 17853
FAKEIP_MARKER = Path("/etc/nx-network-fakeip/active")
FAKEIP_SOCKET = "/run/nx-network-fakeip/mapper.sock"
FAKEIP_UNIT = "nx-network-fakeip.service"
FAKEIP_GROUP = "nx-network-fakeip"
FAKEIP_STANDALONE_RANGE = "198.18.0.1/18"
GATEWAY_FAKE_IP_RANGE = "198.18.0.1/16"
GATEWAY_DOH = "https://1.1.1.1/dns-query"
GATEWAY_DNS_PROBE = "nx-network-admin-ready.invalid"
GATEWAY_STATE = "wireguard-gateway.json"
SUBSCRIPTION_GROUP = "NX-VPN"
SUBSCRIPTION_LIMIT = 3
SUBSCRIPTION_BYTES = 256 * 1024
SUBSCRIPTION_TIMEOUT = 15
SUBSCRIPTION_PORTS = {443, 8443}
SUBSCRIPTION_CREDENTIALS = Path("/run/credentials/mihomo.service")
SUBSCRIPTION_EXCLUSIONS = "direct|reject|reject-drop|pass|pass-rule|rematch|compatible|dns"
SUBSCRIPTION_TYPES = {
    "Shadowsocks", "ShadowsocksR", "Snell", "Socks5", "Http", "Vmess", "Vless", "Trojan",
    "Hysteria", "Hysteria2", "WireGuard", "Tuic", "Ssh", "AnyTLS", "Mieru", "TrustTunnel", "Masque",
    "Sudoku", "ShadowQuic", "OpenVPN", "Tailscale", "ZeroTier", "EasyTier", "GostRelay",
}
RELEASE = "v1.19.34"
RELEASE_BASE = "https://github.com/MetaCubeX/mihomo/releases/download/" + RELEASE
# Published GitHub release asset SHA-256 values, not hashes supplied by the client.
ASSETS = {
    "x86_64": (
        "mihomo-linux-amd64-v1-v1.19.34.gz",
        "0c07340a01408d033dda4088ea2a4c1e4d82aeed7b2f84f7c046e93b6ff3290c",
    ),
    "aarch64": (
        "mihomo-linux-arm64-v1.19.34.gz",
        "daaf78a6240a282cdfd75bcbf98fe321f6bd52765cc29e79f344191198f0b50f",
    ),
}
FILE_LIMIT = 4 * 1024 * 1024
COMPRESSED_LIMIT = 32 * 1024 * 1024
BINARY_LIMIT = 96 * 1024 * 1024
RULE_LIMIT = 2000
NAME_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z")
GROUP_PATTERN = re.compile(r"[^,\x00-\x1f\x7f]{1,128}\Z")
LABEL_PATTERN = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
TOKEN_PATTERN = re.compile(r"[0-9a-f]{32}\Z")
DIGEST_PATTERN = re.compile(r"[0-9a-f]{64}\Z")
VERSION_PATTERN = re.compile(r"(?<!\w)v\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?\b")
COMMAND_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C"}
OPERATIONS = {
    "mihomo.inventory": (),
    "mihomo.install.preview": (),
    "mihomo.install.apply": ("revision",),
    "mihomo.rules.preview": ("provider", "rules"),
    "mihomo.rules.apply": ("provider", "rules", "revision"),
    "mihomo.subscription.preview": ("action",),
    "mihomo.subscription.apply": ("action", "revision"),
    "mihomo.rollback": ("token",),
    "mihomo.probe": ("provider", "domain"),
}


def _require(condition, message):
    if not condition:
        raise ValueError(message)


def _object(value):
    _require(isinstance(value, dict), "Invalid Mihomo object")
    return value


def _path(value):
    _require(isinstance(value, (str, Path)), "Invalid Mihomo path")
    path = Path(value)
    _require(path.is_absolute() and path.resolve() == path, "Unsafe Mihomo path")
    return path


@contextmanager
def _open(path, *, limit, private=False):
    path = _path(path)
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags), "rb") as source:
        metadata = os.fstat(source.fileno())
        mode = stat.S_IMODE(metadata.st_mode)
        _require(
            stat.S_ISREG(metadata.st_mode) and metadata.st_uid in {0, os.geteuid()}
            and not mode & (0o077 if private else 0o022),
            "Unsafe Mihomo file permissions",
        )
        _require(metadata.st_size <= limit, "Mihomo file exceeds size limit")
        yield source, metadata


def _read(path, *, limit=FILE_LIMIT, private=False):
    with _open(path, limit=limit, private=private) as (source, metadata):
        body = source.read(limit + 1)
    _require(len(body) <= limit, "Mihomo file exceeds size limit")
    return body, metadata


def _write(path, data, mode=0o600, owner=None):
    path = _path(path)
    descriptor, temporary = tempfile.mkstemp(prefix=".nxnet-", dir=path.parent)
    try:
        with os.fdopen(descriptor, "wb") as output:
            if owner is not None:
                os.fchown(output.fileno(), *owner)
            os.fchmod(output.fileno(), mode)
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
        _sync_dir(path.parent)
    finally:
        Path(temporary).unlink(missing_ok=True)


def _sync_dir(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _digest(data):
    return hashlib.sha256(data).hexdigest()


def _json_bytes(data):
    return (json.dumps(data, sort_keys=True, ensure_ascii=True) + "\n").encode()


def _yaml_object(data):
    try:
        return _object(yaml.safe_load(data))
    except (yaml.YAMLError, UnicodeError, RecursionError) as error:
        raise ValueError("Invalid Mihomo YAML") from error


def _domain(value):
    _require(isinstance(value, str) and len(value) <= 254 and value.isascii(),
             "Invalid Mihomo domain")
    domain = value.lower().removesuffix(".")
    parts = domain.split(".")
    _require(
        len(domain) <= 253 and all(LABEL_PATTERN.fullmatch(label) for label in parts)
        and not parts[-1].isdigit(),
        "Invalid Mihomo domain",
    )
    return domain


def _rules(value, *, canonical=True):
    _require(isinstance(value, list) and len(value) <= RULE_LIMIT, "Invalid Mihomo rule list")
    result = []
    for line in value:
        _require(
            isinstance(line, str) and 0 < len(line) <= 512 and line.isascii()
            and all(32 <= ord(char) < 127 for char in line),
            "Invalid Mihomo rule",
        )
        if not canonical:
            result.append(line)
            continue
        kind, separator, argument = line.partition(",")
        _require(separator, "Invalid Mihomo rule")
        kind, argument = kind.strip().upper(), argument.strip()
        if kind in {"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD"}:
            argument = _domain(argument)
        elif kind in {"IP-CIDR", "IP-CIDR6", "SRC-IP-CIDR"}:
            network, modifier_separator, modifier = argument.partition(",")
            _require("/" in network and "%" not in network and (
                not modifier_separator or (kind != "SRC-IP-CIDR" and modifier.strip() == "no-resolve")
            ), "Invalid Mihomo CIDR rule")
            try:
                cidr = ipaddress.ip_network(network.strip(), strict=True)
            except ValueError as error:
                raise ValueError("Invalid Mihomo CIDR rule") from error
            _require(
                kind == "SRC-IP-CIDR" or cidr.version == (6 if kind == "IP-CIDR6" else 4),
                "Invalid Mihomo CIDR address family",
            )
            argument = str(cidr) + (",no-resolve" if modifier_separator else "")
        else:
            raise ValueError("Unsupported Mihomo rule type")
        result.append(f"{kind},{argument}")
    return list(dict.fromkeys(result)) if canonical else result


def _provider_rules(data):
    document = _yaml_object(data)
    _require(set(document) == {"payload"}, "Unexpected Mihomo provider document")
    return _rules([] if document["payload"] is None else document["payload"], canonical=False)


def _provider_bytes(rules):
    # Mihomo streams classical YAML lists line by line. A flow list is not equivalent.
    return ("payload:\n" + "".join("  - " + rule + "\n" for rule in rules)).encode("ascii")


def _probe_domains(values):
    _require(isinstance(values, list) and len(values) <= 64, "Invalid Mihomo probe allowlist")
    return [_domain(value) for value in values]


def _controller_policy(value):
    controller = _object(value)
    _require(set(controller) <= {"address", "socket", "secret_file", "proxy_port"},
             "Invalid Mihomo controller policy")
    _require(("address" in controller) != ("socket" in controller), "Invalid Mihomo controller endpoint")
    port = controller.get("proxy_port", MANAGED_PORT)
    _require(type(port) is int and 1 <= port <= 65535, "Invalid Mihomo loopback proxy port")
    if "address" in controller:
        address = controller["address"]
        _require(isinstance(address, str), "Invalid Mihomo loopback controller")
        match = re.fullmatch(r"(127\.0\.0\.1|\[::1\]):([0-9]{1,5})", address)
        _require(match and 1 <= int(match[2]) <= 65535, "Mihomo controller must use a loopback address")
    if "socket" in controller:
        _path(controller["socket"])
    if "secret_file" in controller:
        _path(controller["secret_file"])
    return controller


class _UnixConnection(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("localhost", timeout=5)
        self.path = path

    def connect(self):
        path = _path(self.path)
        _require(stat.S_ISSOCK(path.lstat().st_mode), "Invalid Mihomo controller socket")
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(str(path))


def _controller_request(controller, method, path):
    if "socket" in controller:
        connection = _UnixConnection(controller["socket"])
    else:
        host, port = controller["address"].rsplit(":", 1)
        connection = http.client.HTTPConnection(host.strip("[]"), int(port), timeout=5)
    headers = {}
    if "secret_file" in controller:
        secret = _read(controller["secret_file"], limit=4096, private=True)[0].strip()
        _require(secret and all(33 <= value < 127 for value in secret), "Invalid Mihomo controller secret")
        headers["Authorization"] = "Bearer " + secret.decode("ascii")
    try:
        connection.request(method, path, headers=headers)
        response = connection.getresponse()
        if method == "PUT":
            _require(response.status == 204, "Mihomo provider refresh failed")
            return None
        _require(response.status == 200, "Mihomo controller request failed")
        body = response.read(FILE_LIMIT + 1)
        _require(len(body) <= FILE_LIMIT, "Mihomo controller response exceeds size limit")
        return _object(json.loads(body))
    except (OSError, http.client.HTTPException, UnicodeError, json.JSONDecodeError) as error:
        raise ValueError("Mihomo controller request failed") from error
    finally:
        connection.close()


def _command(args, *, check=True, timeout=20, env=None):
    try:
        result = subprocess.run(
            [str(arg) for arg in args], env=COMMAND_ENV if env is None else env, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=timeout, check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise ValueError("Mihomo command failed") from error
    if check:
        _require(result.returncode == 0, "Mihomo command failed")
    return result


def _systemctl(*args, **options):
    return _command(("/usr/bin/systemctl", *args), **options)


def _validate_config(binary, config, home):
    env = {**COMMAND_ENV, "SAFE_PATHS": str(MANAGED_CONFIG.parent)} if config == MANAGED_CONFIG and (
        home == MANAGED_HOME or Path(home).parent == STATE_DIR
    ) else None
    with _open(binary, limit=BINARY_LIMIT):
        result = _command((binary, "-t", "-d", home, "-f", config), check=False, env=env)
    _require(result.returncode == 0, "Mihomo configuration validation failed")


def _version(binary):
    with _open(binary, limit=BINARY_LIMIT):
        raw = _command((binary, "-v"), check=False)
    match = VERSION_PATTERN.search(raw.stdout.decode("ascii", errors="replace"))
    return match[0] if raw.returncode == 0 and match else ""


def _validate_wiring(config, home, name, spec):
    rule_providers = _object(config.get("rule-providers"))
    configured = _object(rule_providers.get(name))
    _require(
        configured.get("type") == "file" and configured.get("behavior") == "classical"
        and configured.get("format", "yaml") == "yaml" and not configured.get("interval"),
        "Mihomo provider must use a local classical YAML file without scheduled refresh",
    )
    configured_path = configured.get("path")
    _require(isinstance(configured_path, str) and configured_path, "Missing Mihomo provider path")
    _require(_path(home / configured_path) == spec["path"], "Mihomo provider path does not match policy")
    rules = config.get("rules")
    _require(isinstance(rules, list) and any(
        isinstance(rule, str) and tuple(part.strip() for part in rule.split(",")[:3])
        == ("RULE-SET", name, spec["group"])
        for rule in rules
    ), "Mihomo provider is not wired to the approved group")


def _check_runtime(controller, name, spec, expected_count, *, check_route=True):
    providers = _object(_controller_request(controller, "GET", "/providers/rules").get("providers"))
    entry = _object(providers.get(name))
    _require(entry.get("vehicleType") == "File" and entry.get("behavior") == "Classical",
             "Mihomo runtime provider does not match policy")
    _require(entry.get("ruleCount") == expected_count, "Mihomo runtime provider rule count does not match file")
    if check_route:
        rules = _controller_request(controller, "GET", "/rules").get("rules")
        _require(isinstance(rules, list) and any(
            isinstance(rule, dict) and rule.get("type") == "RuleSet"
            and rule.get("payload") == name and rule.get("proxy") == spec["group"]
            and not (rule.get("extra") or {}).get("disabled", False)
            for rule in rules
        ), "Mihomo runtime provider has no approved route")


def _refresh(controller, name, spec, expected_count):
    path = "/providers/rules/" + urllib.parse.quote(name, safe="")
    _controller_request(controller, "PUT", path)
    _check_runtime(controller, name, spec, expected_count, check_route=False)


def _managed_controller():
    return {"socket": str(MANAGED_RUNTIME / "controller.sock"), "proxy_port": MANAGED_PORT}


def _owned_manifest():
    try:
        return _object(json.loads(_read(STATE_DIR / "installation.json", private=True)[0]))
    except FileNotFoundError:
        return None


def _subscription_url(value):
    _require(isinstance(value, str) and 0 < len(value) <= 4096 and value.isascii()
             and all(32 < ord(char) < 127 for char in value) and not any(c in value for c in "\\#"),
             "Mihomo subscription requires a valid HTTPS URL")
    try:
        parts = urllib.parse.urlsplit(value)
        port = parts.port
    except ValueError as error:
        raise ValueError("Mihomo subscription requires a valid HTTPS URL") from error
    _require(parts.scheme == "https" and parts.hostname and parts.username is None
             and parts.password is None and (port is None or port in SUBSCRIPTION_PORTS),
             "Mihomo subscription requires HTTPS on port 443 or 8443 without URL authentication")
    try:
        address = ipaddress.ip_address(parts.hostname)
    except ValueError:
        _require("." in parts.hostname.removesuffix("."), "Mihomo subscription requires a public hostname")
        _domain(parts.hostname)
    else:
        _check_public_address(address)
    return parts


def _check_public_address(address):
    message = "Mihomo subscription must resolve only to public unicast addresses"
    _require(address.is_global and not (address.is_multicast or address.is_reserved), message)
    if address.version == 6:
        _require(address.sixtofour is None and address.teredo is None and address.scope_id is None
                 and address in ipaddress.ip_network("2000::/3"), message)


def _subscription_addresses(host, port):
    try:
        results = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP)
    except OSError as error:
        raise ValueError("Mihomo subscription DNS lookup failed") from error
    addresses = list(dict.fromkeys(row[4][0] for row in results))
    _require(addresses, "Mihomo subscription DNS returned no addresses")
    for value in addresses:
        _check_public_address(ipaddress.ip_address(value))
    return addresses


class _SubscriptionConnection(http.client.HTTPSConnection):
    def __init__(self, host, port, address, context, deadline):
        super().__init__(host, port=port, timeout=max(0.001, min(4, deadline - time.monotonic())), context=context)
        self.address = address

    def connect(self):
        raw = socket.create_connection((self.address, self.port), timeout=self.timeout)
        try:
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
        except BaseException:
            raw.close()
            raise


def _download_subscription(url):
    def timed_out(signum, frame):
        raise ValueError("Mihomo subscription download timed out")

    # The one-request host process has no concurrent network operations. The timer
    # covers synchronous DNS and slow HTTP headers as well as the response body.
    previous_handler = signal.signal(signal.SIGALRM, timed_out)
    previous_timer = signal.setitimer(signal.ITIMER_REAL, SUBSCRIPTION_TIMEOUT)
    try:
        return _download_subscription_https(url, time.monotonic() + SUBSCRIPTION_TIMEOUT)
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous_handler)
        signal.setitimer(signal.ITIMER_REAL, *previous_timer)


def _download_subscription_https(url, deadline):
    context = ssl.create_default_context()
    for _ in range(4):
        parts = _subscription_url(url)
        port = parts.port or 443
        path = urllib.parse.urlunsplit(("", "", parts.path or "/", parts.query, ""))
        addresses = _subscription_addresses(parts.hostname, port)
        for address in addresses:
            _require(time.monotonic() < deadline, "Mihomo subscription download timed out")
            connection = _SubscriptionConnection(parts.hostname, port, address, context, deadline)
            try:
                try:
                    connection.request("GET", path, headers={"User-Agent": "mihomo/" + RELEASE})
                    response = connection.getresponse()
                except (OSError, http.client.HTTPException):
                    continue
                with response:
                    if response.status in {301, 302, 303, 307, 308}:
                        location = response.getheader("Location")
                        _require(location, "Mihomo subscription redirect has no location")
                        url = urllib.parse.urljoin(url, location)
                        break
                    _require(response.status == 200, "Mihomo subscription server returned a non-success status")
                    _require(response.getheader("Content-Encoding", "identity").lower() == "identity",
                             "Mihomo subscription server returned an unsupported encoding")
                    if response.length is not None:
                        _require(0 < response.length <= SUBSCRIPTION_BYTES, "Invalid Mihomo subscription size")
                    body = bytearray()
                    while len(body) <= SUBSCRIPTION_BYTES:
                        _require(time.monotonic() < deadline, "Mihomo subscription download timed out")
                        chunk = response.read1(min(65536, SUBSCRIPTION_BYTES + 1 - len(body)))
                        if not chunk:
                            break
                        body.extend(chunk)
                    _require(0 < len(body) <= SUBSCRIPTION_BYTES and response.length in {None, 0},
                             "Invalid Mihomo subscription size")
                    return bytes(body)
            except (OSError, http.client.HTTPException) as error:
                raise ValueError("Mihomo subscription download failed") from error
            finally:
                connection.close()
        else:
            raise ValueError("Mihomo subscription HTTPS request failed")
    raise ValueError("Too many Mihomo subscription redirects")


class _Host:
    def __init__(self, policy):
        self.policy = _object(policy)
        self.managed = _owned_manifest() is not None
        self.subscription_state = _subscription_state() if self.managed else _empty_subscriptions()
        if self.managed:
            self.binary, self.config, self.home = MANAGED_BINARY, MANAGED_CONFIG, MANAGED_HOME
            self.providers = {
                MANAGED_NAME: {"path": MANAGED_PROVIDER, "group": _subscription_group(self.subscription_state),
                               "probe_domains": ["example.com"]},
            }
            self.controller = _managed_controller()
        else:
            self.binary = _path(policy.get("binary", MANAGED_BINARY))
            self.config = _path(policy.get("config", MANAGED_CONFIG))
            self.home = _path(policy.get("home", self.config.parent))
            self.providers = {}
            for name, entry in _object(policy.get("providers", {})).items():
                spec = _object(entry)
                group = spec.get("group")
                _require(isinstance(name, str) and NAME_PATTERN.fullmatch(name)
                         and isinstance(group, str) and GROUP_PATTERN.fullmatch(group)
                         and group == group.strip(), "Invalid Mihomo provider policy")
                path = _path(spec.get("path"))
                _require(path.is_relative_to(self.home) and path not in {self.config, self.binary}
                         and all(item["path"] != path for item in self.providers.values()),
                         "Unsafe Mihomo provider path")
                self.providers[name] = {
                    "path": path, "group": group,
                    "probe_domains": _probe_domains(spec.get("probe_domains", [])),
                }
            self.controller = _controller_policy(policy["controller"]) if "controller" in policy else None

    def provider(self, name):
        _require(isinstance(name, str) and name in self.providers, "Mihomo provider is outside the allowlist")
        return self.providers[name]

    def require_controller(self):
        _require(self.controller is not None, "Mihomo controller has not been configured")


def _inventory(host):
    exists = host.binary.exists()
    binary = host.binary
    if not exists and binary == MANAGED_BINARY and Path("/usr/bin/mihomo").exists():
        binary = Path("/usr/bin/mihomo")
        exists = True
    providers = []
    config = _yaml_object(_host_config(host)) if host.providers else {}
    checked_at = datetime.now(UTC).isoformat(timespec="seconds")
    for name, spec in sorted(host.providers.items()):
        _validate_wiring(config, host.home, name, spec)
        original = _read(spec["path"])[0]
        providers.append({
            "name": name, "group": spec["group"], "revision": _digest(original),
            "checked_at": checked_at, "rules": _provider_rules(original),
        })
    subscriptions = []
    if host.subscription_state["subscriptions"]:
        exits = _subscription_exits(host.subscription_state, strict=False)
        for name in sorted(host.subscription_state["subscriptions"]):
            labels = exits.get(name, [])
            subscriptions.append({"name": name, "exits": labels[:30], "exit_count": len(labels)})
    return {"version": _version(binary) if exists else "", "installed": exists, "providers": providers,
            "subscriptions_managed": host.managed and host.policy.get("allow_install") is True,
            "subscriptions": subscriptions, "route": host.subscription_state["route"]}


def _target_revision(host):
    return _digest(_json_bytes({
        "config_path": str(host.config), "binary": str(host.binary),
        "home": str(host.home), "controller": host.controller,
    }))


def _plan_rules(host, args):
    host.require_controller()
    name = args["provider"]
    spec = host.provider(name)
    rules = _rules(args["rules"])
    config = _host_config(host)
    _validate_wiring(_yaml_object(config), host.home, name, spec)
    original, metadata = _read(spec["path"])
    before = _provider_rules(original)
    revision = _digest(_json_bytes({
        "name": name, "group": spec["group"], "path": str(spec["path"]),
        "config": _digest(config), "before": _digest(original), "rules": rules,
        "target": _target_revision(host),
    }))
    old_set, new_set = set(before), set(rules)
    return {
        "revision": revision,
        "summary": {"provider": name, "group": spec["group"], "rules": rules,
                    "added": [item for item in rules if item not in old_set],
                    "removed": [item for item in before if item not in new_set]},
    }, original, metadata, _digest(config)


def _state_setup():
    _path(STATE_DIR).mkdir(mode=0o700, parents=True, exist_ok=True)
    metadata = STATE_DIR.stat()
    _require(metadata.st_uid == os.geteuid() and stat.S_IMODE(metadata.st_mode) == 0o700,
             "Unsafe Mihomo state directory")


@contextmanager
def _locked():
    _state_setup()
    lock = STATE_DIR / "lock"
    flags = os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK
    descriptor = os.open(lock, flags, 0o600)
    with os.fdopen(descriptor, "rb") as file:
        metadata = os.fstat(file.fileno())
        _require(stat.S_ISREG(metadata.st_mode) and metadata.st_uid == os.geteuid()
                 and stat.S_IMODE(metadata.st_mode) == 0o600, "Unsafe Mihomo operation lock")
        try:
            fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise ValueError("Another Mihomo operation is in progress") from error
        yield


def _transaction_path(token):
    _require(isinstance(token, str) and TOKEN_PATTERN.fullmatch(token), "Invalid Mihomo rollback token")
    return STATE_DIR / (token + ".json")


def _store_transaction(transaction, *, begin=False):
    _write(_transaction_path(transaction["token"]), _json_bytes(transaction))
    if begin:
        _write(STATE_DIR / "pending", transaction["token"].encode())


def _finish_transaction(transaction, status):
    transaction["status"] = status
    try:
        _store_transaction(transaction)
        (STATE_DIR / "pending").unlink(missing_ok=True)
        _sync_dir(STATE_DIR)
    except OSError as error:
        raise RuntimeError("Mihomo transaction outcome needs recovery") from error


def _read_transaction(token):
    try:
        return _object(json.loads(_read(_transaction_path(token), private=True, limit=2 * FILE_LIMIT)[0]))
    except FileNotFoundError as error:
        raise ValueError("Unknown Mihomo rollback token") from error


def _backup_rules(host, name, original, metadata, config, candidate):
    transaction = {
        "kind": "rules", "status": "pending", "token": secrets.token_hex(16),
        "name": name, "path": str(host.provider(name)["path"]), "config": config,
        "target": _target_revision(host),
        "original": base64.b64encode(original).decode("ascii"), "before": _digest(original),
        "after": _digest(candidate), "mode": stat.S_IMODE(metadata.st_mode),
        "uid": metadata.st_uid, "gid": metadata.st_gid,
    }
    _store_transaction(transaction, begin=True)
    return transaction


def _rollback_rule_files(host, transaction, *, allow_restored):
    name = transaction["name"]
    spec = host.provider(name)
    host.require_controller()
    config = _host_config(host)
    _require(
        _digest(config) == transaction["config"] and str(spec["path"]) == transaction["path"]
        and _target_revision(host) == transaction["target"],
        "Mihomo rollback refused after configuration drift",
    )
    _validate_wiring(_yaml_object(config), host.home, name, spec)
    current, _ = _read(spec["path"])
    hashes = {transaction["after"]}
    if allow_restored:
        hashes.add(transaction["before"])
    _require(_digest(current) in hashes, "Mihomo rollback refused after provider drift")
    return spec, _digest(current)


def _restore_rules(host, transaction):
    spec, current = _rollback_rule_files(host, transaction, allow_restored=True)
    original = base64.b64decode(transaction["original"], validate=True)
    owner = (transaction["uid"], transaction["gid"])
    _require(_digest(original) == transaction["before"], "Invalid Mihomo provider backup")
    if current != transaction["before"]:
        _write(spec["path"], original, transaction["mode"], owner)
    _validate_config(host.binary, host.config, host.home)
    _refresh(host.controller, transaction["name"], spec, len(_provider_rules(original)))


def _apply_rules(host, args):
    preview, original, metadata, config = _plan_rules(host, args)
    _require(args["revision"] == preview["revision"], "Mihomo rules preview is stale")
    name, rules = args["provider"], preview["summary"]["rules"]
    spec = host.provider(name)
    before = _provider_rules(original)
    _check_runtime(host.controller, name, spec, len(before))
    _validate_config(host.binary, host.config, host.home)
    if rules == before:
        return {"token": "", "revision": _digest(original), "changed": False}
    candidate = _provider_bytes(rules)
    transaction = _backup_rules(host, name, original, metadata, config, candidate)
    try:
        _require(_digest(_host_config(host)) == config and _digest(_read(spec["path"])[0])
                 == transaction["before"], "Mihomo files changed during apply")
        _write(spec["path"], candidate, transaction["mode"], (metadata.st_uid, metadata.st_gid))
        _validate_config(host.binary, host.config, host.home)
        _refresh(host.controller, name, spec, len(rules))
    except (ValueError, OSError) as error:
        try:
            _restore_rules(host, transaction)
            _finish_transaction(transaction, "rolled_back")
        except (ValueError, OSError) as rollback_error:
            raise RuntimeError("Mihomo rules apply failed; automatic rollback needs recovery") from rollback_error
        raise ValueError("Mihomo rules apply failed; previous provider restored") from error
    _finish_transaction(transaction, "applied")
    return {"token": transaction["token"], "revision": _digest(candidate), "changed": True}


def _check_install_platform():
    if platform.system() != "Linux":
        raise ValueError("Mihomo installation requires Debian 12/13 or Ubuntu 24.04")
    release = platform.freedesktop_os_release()
    _require((release.get("ID"), release.get("VERSION_ID")) in {
        ("debian", "12"), ("debian", "13"), ("ubuntu", "24.04"),
    }, "Mihomo installation requires Debian 12/13 or Ubuntu 24.04")
    machine = platform.machine()
    _require(machine in ASSETS, "Mihomo installation requires amd64 or arm64")
    return ASSETS[machine]


def _install_content():
    config = _json_bytes({
        "mixed-port": MANAGED_PORT,
        "allow-lan": False,
        "bind-address": "127.0.0.1",
        "mode": "rule",
        "log-level": "warning",
        "external-controller-unix": _managed_controller()["socket"],
        "rule-providers": {
            MANAGED_NAME: {
                "type": "file", "behavior": "classical", "format": "yaml",
                "path": str(MANAGED_PROVIDER),
            },
        },
        "rules": [f"RULE-SET,{MANAGED_NAME},DIRECT", "MATCH,DIRECT"],
    })
    unit = f"""[Unit]
Description=Mihomo local rule-based proxy
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
DynamicUser=yes
RuntimeDirectory={MANAGED_RUNTIME.name}
RuntimeDirectoryMode=0700
Environment=SAFE_PATHS={MANAGED_CONFIG.parent}
ExecStart={MANAGED_BINARY} -d {MANAGED_HOME} -f {MANAGED_CONFIG}
Restart=on-failure
RestartSec=2s
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
UMask=0077

[Install]
WantedBy=multi-user.target
""".encode()
    return {
        MANAGED_CONFIG: (config, 0o644),
        MANAGED_PROVIDER: (_provider_bytes(["DOMAIN,example.com"]), 0o644),
        MANAGED_UNIT: (unit, 0o644),
    }


def _install_paths():
    return {
        "binary": MANAGED_BINARY, "config": MANAGED_CONFIG,
        "provider": MANAGED_PROVIDER, "unit": MANAGED_UNIT,
    }


def _installed_hash(path):
    with _open(path, limit=BINARY_LIMIT if path == MANAGED_BINARY else FILE_LIMIT) as (source, _):
        return hashlib.file_digest(source, "sha256").hexdigest()


def _validate_managed_installation(manifest):
    hashes = _object(manifest.get("files"))
    _require(manifest.get("version") == RELEASE, "Managed Mihomo release differs from the pin")
    for name, path in _install_paths().items():
        if name != "provider":
            _require(_installed_hash(path) == hashes.get(name), "Managed Mihomo installation has changed")


def _empty_subscriptions():
    return {"route": "direct", "subscriptions": {}}


def _subscription_state():
    try:
        state = _object(json.loads(_read(STATE_DIR / "subscriptions.json", private=True)[0]))
    except FileNotFoundError:
        return _empty_subscriptions()
    _require(set(state) == {"route", "subscriptions"} and state["route"] in ("direct", "vpn"),
             "Invalid Mihomo subscription state")
    entries = _object(state["subscriptions"])
    _require(len(entries) <= SUBSCRIPTION_LIMIT and (entries or state["route"] == "direct"),
             "Invalid Mihomo subscription state")
    for name, entry in entries.items():
        _require(NAME_PATTERN.fullmatch(name) and isinstance(entry, dict) and set(entry) == {"url", "digest"}
                 and isinstance(entry["digest"], str) and DIGEST_PATTERN.fullmatch(entry["digest"]),
                 "Invalid Mihomo subscription state")
        _subscription_url(entry["url"])
    return state


def _subscription_group(state):
    return SUBSCRIPTION_GROUP if state["route"] == "vpn" else "DIRECT"


def _subscription_active_config():
    return MANAGED_CONFIG.with_name("nx-network-admin-subscriptions.json")


def _subscription_dropin():
    return MANAGED_UNIT.with_suffix(".service.d") / "90-nx-network-admin-subscriptions.conf"


def _subscription_payload(digest):
    _require(isinstance(digest, str) and DIGEST_PATTERN.fullmatch(digest), "Invalid Mihomo subscription snapshot")
    return STATE_DIR / f"subscription-{digest}.data"


def _gateway_state():
    path = STATE_DIR / GATEWAY_STATE
    if not path.exists() and not path.is_symlink():
        return None
    try:
        state = _object(json.loads(_read(path, private=True, limit=8192)[0]))
    except FileNotFoundError:
        return None
    _require(state.get("phase") in {"preparing", "applied", "reverting"},
             "Invalid WireGuard gateway state")
    return None if state["phase"] == "reverting" else state


def _gateway_enabled():
    return _gateway_state() is not None


def _gateway_options(enabled, dns):
    if enabled is not None:
        return enabled, dns if enabled else None
    state = _gateway_state()
    if state is None:
        return False, None
    settings = state.get("dns")
    if settings is None:
        return True, None
    return True, {**settings, "interface": state["interface"]}


def _supports_fakeip_ha():
    manifest = _owned_manifest()
    return manifest is not None and manifest.get("fakeip_standalone_range") == FAKEIP_STANDALONE_RANGE


def _fakeip_marker_active():
    if not FAKEIP_MARKER.exists() and not FAKEIP_MARKER.is_symlink():
        return False
    marker, _ = _read(FAKEIP_MARKER, limit=16, private=True)
    _require(marker == b"active\n", "Invalid managed Fake-IP activation marker")
    return True


def _managed_gateway_dns(config, settings):
    address = str(ipaddress.IPv4Address(settings["address"]))
    _require(settings["mode"] == "fake-ip", "Invalid WireGuard gateway DNS mode")
    dns_range = FAKEIP_STANDALONE_RANGE if _supports_fakeip_ha() and not _fakeip_marker_active() else GATEWAY_FAKE_IP_RANGE
    config["dns"] = {
        "enable": True, "ipv6": False, "listen": f"{address}:{GATEWAY_DNS_PORT}",
        "enhanced-mode": "fake-ip", "fake-ip-range": dns_range,
        "fake-ip-filter-mode": "rule", "fake-ip-ttl": 5,
        "fake-ip-filter": [f"RULE-SET,{MANAGED_NAME},fake-ip", "MATCH,real-ip"],
        "default-nameserver": ["1.1.1.1"], "nameserver": [GATEWAY_DOH],
        "proxy-server-nameserver": [GATEWAY_DOH], "direct-nameserver": [GATEWAY_DOH],
        "use-hosts": True, "use-system-hosts": True,
    }
    config["hosts"] = {GATEWAY_DNS_PROBE: "127.0.0.1"}


def _subscription_config(state, credential_directory, *, gateway_enabled=None, gateway_dns=None):
    config = _yaml_object(_install_content()[MANAGED_CONFIG][0])
    names = sorted(state["subscriptions"])
    config["rules"][0] = f"RULE-SET,{MANAGED_NAME},{_subscription_group(state)}"
    gateway_enabled, gateway_dns = _gateway_options(gateway_enabled, gateway_dns)
    if gateway_enabled:
        config["tproxy-port"] = GATEWAY_PORT
        config["sniffer"] = {
            "enable": True, "override-destination": False,
            "sniff": {"HTTP": {"ports": [80, "8080-8880"]},
                      "TLS": {"ports": [443, 8443]}, "QUIC": {"ports": [443]}},
        }
        if gateway_dns is not None:
            _managed_gateway_dns(config, gateway_dns)
    if not names:
        return _json_bytes(config)
    config["proxy-providers"] = {
        f"nx-sub-{name}": {
            "type": "file", "path": str(credential_directory / f"nx-sub-{name}"),
            "exclude-type": SUBSCRIPTION_EXCLUSIONS,
            "override": {"additional-prefix": f"[{name}] "},
        }
        for name in names
    }
    config["proxy-groups"] = [{
        "name": SUBSCRIPTION_GROUP, "type": "select", "empty-fallback": "REJECT",
        "use": [f"nx-sub-{name}" for name in names],
    }]
    return _json_bytes(config)


def _subscription_files(state, *, gateway_enabled=None, gateway_dns=None):
    config, dropin = _subscription_active_config(), _subscription_dropin()
    gateway_enabled, gateway_dns = _gateway_options(gateway_enabled, gateway_dns)
    if not state["subscriptions"] and not gateway_enabled:
        return {config: None, dropin: None}
    lines = [
        "[Service]", "ExecStart=",
        f"ExecStart={MANAGED_BINARY} -d {MANAGED_HOME} -f {config}",
        f'Environment="SAFE_PATHS={MANAGED_CONFIG.parent}:{SUBSCRIPTION_CREDENTIALS}"',
        # Subscription-controlled node labels and parse errors must stay out of journald.
        "StandardOutput=null", "StandardError=null",
    ]
    if gateway_enabled:
        lines.extend(("AmbientCapabilities=CAP_NET_RAW", "CapabilityBoundingSet=CAP_NET_RAW"))
    for name, entry in sorted(state["subscriptions"].items()):
        lines.append(f"LoadCredential=nx-sub-{name}:{_subscription_payload(entry['digest'])}")
    if gateway_dns is not None:
        interface = gateway_dns["interface"]
        _require(isinstance(interface, str) and re.fullmatch(r"wg-nx[A-Za-z0-9_.-]{0,10}", interface),
                 "Invalid WireGuard interface for the DNS listener")
        unit = f"wg-quick@{interface}.service"
        lines.extend(("", "[Unit]", f"Wants={unit}", f"After={unit}"))
        if _fakeip_marker_active():
            lines.extend((f"Wants={FAKEIP_UNIT}", f"After={FAKEIP_UNIT}", "", "[Service]",
                          f"Environment=NX_FAKEIP_SOCKET={FAKEIP_SOCKET}", f"SupplementaryGroups={FAKEIP_GROUP}"))
    return {config: _subscription_config(state, SUBSCRIPTION_CREDENTIALS, gateway_enabled=gateway_enabled,
                                         gateway_dns=gateway_dns),
            dropin: ("\n".join(lines) + "\n").encode()}


def _read_optional(path):
    try:
        return _read(path)[0]
    except FileNotFoundError:
        return None


def _check_subscription_files(state, alternative=None):
    other = {} if alternative is None else _subscription_files(alternative)
    for path, body in _subscription_files(state).items():
        accepted = {body, other[path]} if path in other else {body}
        _require(_read_optional(path) in accepted, "Mihomo subscription configuration drift detected")


def _host_config(host):
    config = host.config
    if host.managed:
        _check_subscription_files(host.subscription_state)
        if host.subscription_state["subscriptions"] or _gateway_enabled():
            config = _subscription_active_config()
    return _read(config)[0]


def _subscription_key(*, create=False):
    path = STATE_DIR / "subscription.key"
    try:
        key = _read(path, private=True, limit=32)[0]
    except FileNotFoundError:
        _require(create, "Mihomo subscription rollback belongs to an earlier installation")
        key = secrets.token_bytes(32)
        _write(path, key)
    _require(len(key) == 32, "Invalid Mihomo subscription key")
    return key


def _plan_subscription(host, args):
    _require(host.managed and host.policy.get("allow_install") is True,
             "Mihomo subscriptions require an addon-managed installation")
    _validate_managed_installation(_owned_manifest())
    state = host.subscription_state
    _check_subscription_files(state)
    entries = state["subscriptions"]
    action, name = args["action"], args.get("name", "")
    _require(isinstance(action, str) and action in {"upsert", "delete", "route", "refresh"},
             "Invalid Mihomo subscription action")
    required = {"action"} | ({"route"} if action == "route" else {"name"})
    if action == "upsert":
        required.add("url")
    supplied = set(args) - {"revision"}
    optional = {"route"} if action in {"upsert", "delete"} else set()
    _require(required <= supplied <= required | optional, "Invalid Mihomo subscription arguments")
    if action != "route":
        _require(isinstance(name, str) and NAME_PATTERN.fullmatch(name), "Invalid Mihomo subscription name")
    if action == "upsert":
        _subscription_url(args["url"])
        _require(name in entries or len(entries) < SUBSCRIPTION_LIMIT, "Too many Mihomo subscriptions")
    if action in {"delete", "refresh"}:
        _require(name in entries, "Unknown Mihomo subscription")
    count = len(entries) + int(action == "upsert" and name not in entries) - int(action == "delete")
    route = args.get("route", state["route"] if count else "direct")
    _require(route in ("direct", "vpn") and (route == "direct" or count),
             "Mihomo VPN routing requires a subscription")
    summary = {"name": name, "action": action, "route": route,
               "group": _subscription_group({"route": route}), "subscription_count": count}
    body = _json_bytes({"state": state, "summary": summary, "url": args.get("url"),
                        "target": _target_revision(host), "installation": _owned_manifest()})
    revision = hmac.digest(_subscription_key(create=True), body, "sha256").hex()
    return {"revision": revision, "summary": summary}


def _store_subscription_payload(body):
    digest = _digest(body)
    path = _subscription_payload(digest)
    if path.exists():
        _require(_digest(_read(path, private=True, limit=SUBSCRIPTION_BYTES)[0]) == digest,
                 "Mihomo subscription snapshot drift detected")
    else:
        _write(path, body)
    return digest


def _read_subscription_payload(entry):
    body = _read(_subscription_payload(entry["digest"]), private=True, limit=SUBSCRIPTION_BYTES)[0]
    _require(_digest(body) == entry["digest"], "Mihomo subscription snapshot drift detected")
    return body


def _validate_subscription_candidate(state, *, gateway_enabled=None, gateway_dns=None):
    if not state["subscriptions"] and gateway_enabled is not True:
        return
    with tempfile.TemporaryDirectory(prefix="validate-subscription-", dir=STATE_DIR) as directory:
        home = Path(directory)
        for name, entry in state["subscriptions"].items():
            _write(home / f"nx-sub-{name}", _read_subscription_payload(entry))
        config = home / "config.json"
        _write(config, _subscription_config(state, home, gateway_enabled=gateway_enabled, gateway_dns=gateway_dns))
        env = {**COMMAND_ENV, "SAFE_PATHS": str(MANAGED_CONFIG.parent)}
        with _open(MANAGED_BINARY, limit=BINARY_LIMIT):
            result = _command((MANAGED_BINARY, "-t", "-d", home, "-f", config), check=False, env=env)
        _require(result.returncode == 0, "Mihomo subscription configuration validation failed")


def _subscription_exits(state, *, strict):
    try:
        raw = _controller_request(_managed_controller(), "GET", "/providers/proxies")
        providers = _object(raw.get("providers"))
        exits = {}
        for name in state["subscriptions"]:
            provider = _object(providers.get(f"nx-sub-{name}"))
            proxies = provider.get("proxies")
            _require(provider.get("vehicleType") == "File" and isinstance(proxies, list) and proxies,
                     "Mihomo subscription has no loaded exits")
            labels = []
            for index, entry in enumerate(proxies, 1):
                protocol = _object(entry).get("type")
                _require(isinstance(protocol, str) and protocol in SUBSCRIPTION_TYPES,
                         "Mihomo subscription contains an unsupported exit type")
                # Provider-controlled names may contain credentials, URLs, or account information.
                labels.append(f"{protocol} {index}")
            exits[name] = labels
        return exits
    except ValueError:
        if strict:
            raise
        return {}


def _reload_subscriptions(state):
    _systemctl("daemon-reload")
    _systemctl("restart", "mihomo.service", timeout=20)
    _installed_health(_subscription_group(state))
    if state["subscriptions"]:
        _subscription_exits(state, strict=True)
        group = _controller_request(_managed_controller(), "GET", f"/proxies/{SUBSCRIPTION_GROUP}")
        selected = group.get("now")
        _require(group.get("type") == "Selector" and group.get("emptyFallback") == "REJECT"
                 and isinstance(group.get("all"), list) and isinstance(selected, str) and selected in group["all"]
                 and selected not in {"DIRECT", "REJECT", "COMPATIBLE"},
                 "Mihomo VPN group has no active subscription exit")


def _set_subscription_file(path, content, *, mode=0o644):
    if content is None:
        if path.exists():
            path.unlink()
            _sync_dir(path.parent)
        return
    if not path.parent.exists():
        path.parent.mkdir(mode=0o755)
        path.parent.chmod(0o755)
    _write(path, content, mode)


def _activate_subscriptions(state):
    for path, body in _subscription_files(state).items():
        _set_subscription_file(path, body)
    body = _json_bytes(state) if state["subscriptions"] else None
    _set_subscription_file(STATE_DIR / "subscriptions.json", body, mode=0o600)
    _reload_subscriptions(state)


def _check_subscription_rollback(host, transaction, *, allow_restored):
    _require(host.managed and _subscription_target(host) == transaction["target"],
             "Mihomo subscription rollback refused after target drift")
    _validate_managed_installation(_owned_manifest())
    before, after = transaction["before"], transaction["after"]
    accepted = (before, after) if allow_restored else (after,)
    _require(host.subscription_state in accepted, "Mihomo subscription rollback refused after state drift")
    _check_subscription_files(after, alternative=before if allow_restored else None)


def _restore_subscriptions(host, transaction):
    _check_subscription_rollback(host, transaction, allow_restored=True)
    for entry in transaction["before"]["subscriptions"].values():
        _read_subscription_payload(entry)
    _activate_subscriptions(transaction["before"])


def _subscription_target(host):
    return hmac.digest(_subscription_key(), _target_revision(host).encode("ascii"), "sha256").hex()


def _apply_subscription(host, args):
    preview = _plan_subscription(host, args)
    _require(isinstance(args["revision"], str) and DIGEST_PATTERN.fullmatch(args["revision"])
             and hmac.compare_digest(args["revision"], preview["revision"]), "Mihomo subscription preview is stale")
    before = host.subscription_state
    for entry in before["subscriptions"].values():
        _read_subscription_payload(entry)
    action, name, route = (preview["summary"][key] for key in ("action", "name", "route"))
    entries = dict(before["subscriptions"])
    if action in {"upsert", "refresh"}:
        url = args["url"] if action == "upsert" else entries[name]["url"]
        body = _download_subscription(url)
        entries[name] = {"url": url, "digest": _store_subscription_payload(body)}
    elif action == "delete":
        del entries[name]
    after = {"route": route, "subscriptions": entries}
    if before == after:
        return {"token": "", "revision": preview["revision"], "changed": False}
    _validate_subscription_candidate(after)
    _require(_plan_subscription(_Host(host.policy), args)["revision"] == preview["revision"],
             "Mihomo subscription preview is stale")
    active = _systemctl("is-active", "mihomo.service", check=False)
    _require(active.stdout.strip() == b"active", "Managed Mihomo service is not running")
    transaction = {"kind": "subscription", "status": "pending", "token": secrets.token_hex(16),
                   "target": _subscription_target(host), "before": before, "after": after}
    _store_transaction(transaction, begin=True)
    try:
        _activate_subscriptions(after)
    except (ValueError, OSError) as error:
        try:
            _restore_subscriptions(_Host(host.policy), transaction)
            _finish_transaction(transaction, "rolled_back")
        except (ValueError, OSError) as rollback_error:
            raise RuntimeError("Mihomo subscription apply failed; automatic rollback needs recovery") from rollback_error
        raise ValueError("Mihomo subscription apply failed; previous profile restored") from error
    _finish_transaction(transaction, "applied")
    return {"token": transaction["token"], "revision": preview["revision"], "changed": True}


def _plan_install(host):
    _require(host.policy.get("allow_install") is True, "Mihomo installation is disabled in host policy")
    asset, sha256 = _check_install_platform()
    if host.managed:
        _validate_managed_installation(_owned_manifest())
        _check_subscription_files(host.subscription_state)
    else:
        _require(not (set(host.policy) & {"binary", "config", "home", "controller", "providers"}),
                 "Mihomo installation requires a fresh host policy")
        for path in (*_install_paths().values(), MANAGED_RUNTIME, MANAGED_CONFIG.parent,
                     Path("/usr/bin/mihomo"), Path("/usr/local/sbin/mihomo"), Path("/usr/sbin/mihomo")):
            _require(not path.exists() and not path.is_symlink(), "An existing Mihomo installation was detected")
        state = _systemctl("show", "--property=LoadState", "--value", "mihomo.service", check=False)
        _require(state.stdout.strip() == b"not-found", "Mihomo systemd unit already exists or systemd is unavailable")
    summary = {
        "version": RELEASE, "asset": asset, "sha256": sha256, "already_installed": host.managed,
        "provider": MANAGED_NAME, "group": _subscription_group(host.subscription_state), "proxy_port": MANAGED_PORT,
    }
    return {"revision": _digest(_json_bytes(summary)), "summary": summary}


class _ReleaseRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target = urllib.parse.urlsplit(newurl)
        _require(target.scheme == "https" and target.netloc == "release-assets.githubusercontent.com",
                 "Unexpected Mihomo download redirect")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _download_binary(asset, expected_hash):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _ReleaseRedirect())
    try:
        with opener.open(RELEASE_BASE + "/" + asset, timeout=30) as response:
            compressed = response.read(COMPRESSED_LIMIT + 1)
    except OSError as error:
        raise ValueError("Mihomo release download failed") from error
    _require(len(compressed) <= COMPRESSED_LIMIT and _digest(compressed) == expected_hash,
             "Mihomo release SHA-256 verification failed")
    try:
        with gzip.GzipFile(fileobj=BytesIO(compressed)) as stream:
            binary = stream.read(BINARY_LIMIT + 1)
    except (OSError, EOFError) as error:
        raise ValueError("Invalid Mihomo release archive") from error
    _require(0 < len(binary) <= BINARY_LIMIT and binary.startswith(b"\x7fELF"),
             "Invalid Mihomo release binary")
    return binary


def _installed_health(group="DIRECT"):
    controller = _managed_controller()
    for _ in range(12):
        try:
            version = _controller_request(controller, "GET", "/version")
            if version.get("version") == RELEASE:
                settings = _controller_request(controller, "GET", "/configs")
                _require(settings.get("mixed-port") == MANAGED_PORT and settings.get("allow-lan") is False,
                         "Managed Mihomo proxy is not listening on loopback")
                if _gateway_enabled():
                    _require(settings.get("tproxy-port") == GATEWAY_PORT,
                             "Mihomo transparent listener is not configured")
                _check_runtime(controller, MANAGED_NAME, {"group": group},
                               len(_provider_rules(_read(MANAGED_PROVIDER)[0])))
                return
        except ValueError:
            pass
        time.sleep(0.25)
    raise ValueError("Managed Mihomo failed its startup checks")


def _restore_install(transaction, *, pending=False):
    _require(not _gateway_enabled(), "Disable the WireGuard gateway before restoring Mihomo")
    paths = _install_paths()
    for key, path in paths.items():
        if pending and not path.exists() and not path.is_symlink():
            continue
        _require(_installed_hash(path) == transaction["files"][key],
                 "Mihomo uninstall refused after installation drift")
    if MANAGED_UNIT.exists():
        _systemctl("disable", "--now", "mihomo.service")
        state = _systemctl("is-active", "mihomo.service", check=False)
        _require(state.stdout.strip() in {b"inactive", b"failed"}, "Managed Mihomo is still active")
    for path in reversed(list(paths.values())):
        path.unlink(missing_ok=True)
        if path.parent.is_dir():
            _sync_dir(path.parent)
    for directory in (MANAGED_PROVIDER.parent, MANAGED_CONFIG.parent):
        try:
            directory.rmdir()
        except FileNotFoundError:
            continue
        except OSError:
            if not directory.is_dir() or not any(directory.iterdir()):
                raise
    _systemctl("daemon-reload")
    (STATE_DIR / "installation.json").unlink(missing_ok=True)
    (STATE_DIR / "subscription.key").unlink(missing_ok=True)
    _sync_dir(STATE_DIR)


def _apply_install(host, args, *, token=None):
    plan = _plan_install(host)
    _require(args["revision"] == plan["revision"], "Mihomo install preview is stale")
    if host.managed:
        if host.subscription_state["subscriptions"]:
            _check_subscription_files(host.subscription_state)
            _installed_health(_subscription_group(host.subscription_state))
        else:
            _installed_health()
        return {"token": "", "version": RELEASE, "changed": False}
    summary = plan["summary"]
    binary = _download_binary(summary["asset"], summary["sha256"])
    _require(_plan_install(host)["revision"] == plan["revision"], "Mihomo install preview is stale")
    files = _install_content()
    files[MANAGED_BINARY] = (binary, 0o755)
    transaction = {
        "kind": "install", "status": "pending", "token": token or secrets.token_hex(16),
        "version": RELEASE,
        "files": {name: _digest(files[path][0]) for name, path in _install_paths().items()},
    }
    _store_transaction(transaction, begin=True)
    try:
        for directory in (MANAGED_CONFIG.parent, MANAGED_PROVIDER.parent):
            directory.mkdir(mode=0o755)
            directory.chmod(0o755)
        for path, (content, mode) in files.items():
            _write(path, content, mode)
        _require(_version(MANAGED_BINARY) == RELEASE, "Mihomo binary version does not match release")
        with tempfile.TemporaryDirectory(prefix="validate-", dir=STATE_DIR) as home:
            _validate_config(MANAGED_BINARY, MANAGED_CONFIG, Path(home))
        _systemctl("daemon-reload")
        _systemctl("enable", "--now", "mihomo.service", timeout=30)
        _installed_health()
        _write(STATE_DIR / "installation.json", _json_bytes({
            "version": RELEASE, "files": transaction["files"], "fakeip_standalone_range": FAKEIP_STANDALONE_RANGE,
        }))
    except (ValueError, OSError) as error:
        try:
            _restore_install(transaction, pending=True)
            _finish_transaction(transaction, "rolled_back")
        except (ValueError, OSError) as rollback_error:
            raise RuntimeError("Mihomo installation failed; automatic rollback needs recovery") from rollback_error
        raise ValueError("Mihomo installation failed; previous host state restored") from error
    _finish_transaction(transaction, "applied")
    return {"token": transaction["token"], "version": RELEASE, "changed": True}


def _recover(policy):
    try:
        token = _read(STATE_DIR / "pending", limit=32, private=True)[0].decode("ascii")
    except FileNotFoundError:
        return
    transaction = _read_transaction(token)
    try:
        if transaction["status"] in {"pending", "reverting"}:
            if transaction["kind"] == "rules":
                _restore_rules(_Host(policy), transaction)
            elif transaction["kind"] == "subscription":
                _restore_subscriptions(_Host(policy), transaction)
            else:
                _restore_install(transaction, pending=True)
            _finish_transaction(transaction, "rolled_back")
        else:
            _finish_transaction(transaction, transaction["status"])
    except (ValueError, OSError) as error:
        raise RuntimeError("Pending Mihomo rollback needs recovery") from error


def _rollback(host, args):
    transaction = _read_transaction(args["token"])
    if transaction["status"] == "rolled_back":
        return {"rolled_back": True, "changed": False}
    _require(transaction["status"] == "applied", "Mihomo rollback token is not ready")
    if transaction["kind"] == "rules":
        _rollback_rule_files(host, transaction, allow_restored=False)
    elif transaction["kind"] == "subscription":
        _check_subscription_rollback(host, transaction, allow_restored=False)
    else:
        _require(host.managed, "No managed Mihomo installation to roll back")
        _require(not host.subscription_state["subscriptions"], "Mihomo uninstall refused after subscription changes")
        _check_subscription_files(host.subscription_state)
        for name, path in _install_paths().items():
            _require(_installed_hash(path) == transaction["files"][name],
                     "Mihomo uninstall refused after installation drift")
    transaction["status"] = "reverting"
    _store_transaction(transaction, begin=True)
    try:
        if transaction["kind"] == "rules":
            _restore_rules(host, transaction)
        elif transaction["kind"] == "subscription":
            _restore_subscriptions(host, transaction)
        else:
            _restore_install(transaction)
        _finish_transaction(transaction, "rolled_back")
    except (ValueError, OSError) as error:
        raise RuntimeError("Mihomo rollback needs recovery") from error
    return {"rolled_back": True, "changed": True}


def _connect_header(connection, domain):
    request = f"CONNECT {domain}:443 HTTP/1.1\r\nHost: {domain}:443\r\n\r\n"
    connection.sendall(request.encode("ascii"))
    headers = bytearray()
    while b"\r\n\r\n" not in headers:
        chunk = connection.recv(4096)
        if not chunk or len(headers) + len(chunk) > 16384:
            return False
        headers.extend(chunk)
    return bool(re.fullmatch(rb"HTTP/1\.[01] 200(?: [^\r\n]*)?", headers.split(b"\r\n", 1)[0]))


def _probe(host, args):
    host.require_controller()
    name = args["provider"]
    spec = host.provider(name)
    domain = _domain(args["domain"])
    _require(domain in spec["probe_domains"], "Mihomo probe domain is outside the allowlist")
    config = _yaml_object(_host_config(host))
    _validate_wiring(config, host.home, name, spec)
    result = {"observed": False, "matched": False, "rule": "", "chain": [], "domain": domain}
    try:
        with socket.create_connection(("127.0.0.1", host.controller.get("proxy_port", MANAGED_PORT)), 5) as conn:
            port = str(conn.getsockname()[1])
            if not _connect_header(conn, domain):
                return result
            context = ssl.create_default_context()
            with context.wrap_socket(conn, server_hostname=domain):
                for _ in range(3):
                    entries = _controller_request(host.controller, "GET", "/connections").get("connections")
                    if not isinstance(entries, list):
                        continue
                    for row in entries:
                        if not isinstance(row, dict) or not isinstance(row.get("metadata"), dict):
                            continue
                        metadata = row["metadata"]
                        if (str(metadata.get("sourcePort")) != port or metadata.get("host") != domain
                                or metadata.get("sourceIP") != "127.0.0.1"):
                            continue
                        chains = row.get("chains", [])
                        _require(isinstance(chains, list) and all(isinstance(chain, str) for chain in chains),
                                 "Invalid Mihomo probe chain")
                        matched = row.get("rule") == "RuleSet" and row.get("rulePayload") == name and (
                            spec["group"] in chains
                        )
                        rule = row.get("rule", "")
                        _require(isinstance(rule, str) and NAME_PATTERN.fullmatch(rule), "Invalid Mihomo probe rule")
                        if host.managed and host.subscription_state["subscriptions"]:
                            chains = [chain if chain in {SUBSCRIPTION_GROUP, "DIRECT", "REJECT"}
                                      else "Subscription exit" for chain in chains]
                        else:
                            _require(all(GROUP_PATTERN.fullmatch(chain) and "://" not in chain and "@" not in chain
                                         for chain in chains), "Invalid Mihomo probe chain")
                        return {"observed": True, "matched": matched, "rule": rule,
                                "chain": chains, "domain": domain}
                    time.sleep(0.1)
    except (OSError, ValueError):
        return result
    return result


def handle(op, args, policy):
    """Apply a fixed operation to the local host and return JSON-safe metadata."""
    _require(isinstance(op, str) and op in OPERATIONS, "Unsupported Mihomo operation")
    _require(isinstance(args, dict), "Invalid Mihomo arguments")
    required = set(OPERATIONS[op])
    optional = {"name", "url", "route"} if op.startswith("mihomo.subscription.") else set()
    _require(required <= set(args) <= required | optional, "Invalid Mihomo arguments")
    try:
        if op == "mihomo.inventory":
            return _inventory(_Host(policy))
        if op == "mihomo.rules.preview":
            return _plan_rules(_Host(policy), args)[0]
        if op == "mihomo.install.preview":
            return _plan_install(_Host(policy))
        if op == "mihomo.probe":
            return _probe(_Host(policy), args)
        if op == "mihomo.subscription.preview":
            with _locked():
                return _plan_subscription(_Host(policy), args)
        with _locked():
            _recover(policy)
            host = _Host(policy)
            if op == "mihomo.rules.apply":
                return _apply_rules(host, args)
            if op == "mihomo.install.apply":
                return _apply_install(host, args)
            if op == "mihomo.subscription.apply":
                return _apply_subscription(host, args)
            return _rollback(host, args)
    except (OSError, UnicodeError, json.JSONDecodeError, RecursionError) as error:
        raise ValueError("Mihomo host state is unavailable or invalid") from error
