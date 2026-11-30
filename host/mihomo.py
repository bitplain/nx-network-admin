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
SUBSCRIPTION_FALLBACK = "PROXY"
SUBSCRIPTION_CHAIN = "NX-VPN-SUBSCRIPTIONS"
SUBSCRIPTION_CHECK = {
    "url": "https://www.gstatic.com/generate_204", "expected-status": 204,
    "interval": 30, "timeout": 3000, "lazy": False,
}
SUBSCRIPTION_LIMIT = 3
SUBSCRIPTION_BYTES = 256 * 1024
SUBSCRIPTION_TIMEOUT = 15
SUBSCRIPTION_PORTS = {443, 8443}
SUBSCRIPTION_CREDENTIALS = Path("/run/credentials/mihomo.service")
SUBSCRIPTION_EXCLUSIONS = "direct|reject|reject-drop|pass|pass-rule|rematch|compatible|dns"
ADOPTED_SUBSCRIPTION_DIRECTORY = "nx-network-admin-subscriptions"
CREATED_PROVIDER_DIRECTORY = "nx-network-admin-rules"
SUBSCRIPTION_PROVIDER_PREFIX = "nx-sub-"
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
CREATED_PROVIDER_NAME = re.compile(r"[a-z0-9][a-z0-9_-]{0,31}\Z")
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
    "mihomo.domain.preview": ("provider", "domain", "domain_type"),
    "mihomo.domain.apply": ("provider", "domain", "domain_type", "revision"),
    "mihomo.provider.preview": ("provider", "group"),
    "mihomo.provider.apply": ("provider", "group", "revision"),
    "mihomo.peer_exit.preview": ("interface", "public_key", "exit"),
    "mihomo.peer_exit.apply": ("interface", "public_key", "exit", "revision"),
    "mihomo.fallback.preview": ("group", "members"),
    "mihomo.fallback.apply": ("group", "members", "revision"),
    "mihomo.subscription.preview": ("action",),
    "mihomo.subscription.apply": ("action", "revision"),
    "mihomo.rollback": ("token",),
    "mihomo.probe": ("provider", "domain"),
}


def _peer_routes():
    if __package__:
        from . import peer_routes
    else:
        import peer_routes
    return peer_routes


class MihomoRecoveryError(RuntimeError):
    def __init__(self, message, token):
        super().__init__(message)
        self.recovery_token = token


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


def _controller_request(controller, method, path, body=None):
    if "socket" in controller:
        connection = _UnixConnection(controller["socket"])
    else:
        host, port = controller["address"].rsplit(":", 1)
        connection = http.client.HTTPConnection(host.strip("[]"), int(port), timeout=5)
    if path == "/configs?force=false":
        connection.timeout = 22
    headers = {}
    if "secret_file" in controller:
        secret = _read(controller["secret_file"], limit=4096, private=True)[0].strip()
        _require(secret and all(33 <= value < 127 for value in secret), "Invalid Mihomo controller secret")
        headers["Authorization"] = "Bearer " + secret.decode("ascii")
    try:
        if body is not None:
            headers["Content-Type"] = "application/json"
        connection.request(method, path, body=body, headers=headers)
        response = connection.getresponse()
        if method in {"PUT", "DELETE"}:
            _require(response.status == 204, "Mihomo controller update failed")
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
        self.allow_provider_create = not self.managed and policy.get("allow_rule_provider_create") is True
        self.subscription_groups = ()
        self.subscription_select_group = ""
        if "subscription_select_group" in self.policy:
            _require(not self.managed and "subscription_groups" not in self.policy
                     and self.policy["subscription_select_group"] == SUBSCRIPTION_GROUP,
                     "Dedicated subscription group policy requires NX-VPN on externally managed Mihomo")
            self.subscription_select_group = SUBSCRIPTION_GROUP
            self.subscription_groups = (SUBSCRIPTION_GROUP,)
        if not self.managed and "subscription_groups" in self.policy:
            groups = self.policy["subscription_groups"]
            _require(isinstance(groups, list) and 0 < len(groups) <= 16 and all(
                isinstance(name, str) and GROUP_PATTERN.fullmatch(name) and name == name.strip()
                for name in groups
            ) and len(set(groups)) == len(groups), "Invalid Mihomo subscription group policy")
            self.subscription_groups = tuple(sorted(groups))
        self.subscription_state = _subscription_state() if self.managed or self.subscription_groups else _empty_subscriptions()
        owned_group = self.subscription_state.get("dedicated_group")
        _require(not owned_group or owned_group == self.subscription_select_group,
                 "Mihomo dedicated subscription group policy has changed")
        _require(not self.subscription_select_group or owned_group or not self.subscription_state["subscriptions"],
                 "Remove subscriptions from the previous Mihomo selector before enabling NX-VPN")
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
            if self.allow_provider_create:
                owned, _ = _created_provider_state()
                for name, group in owned.items():
                    _require(name not in self.providers, "Managed Mihomo rule provider collides with an approved provider")
                    path = _created_provider_path(self, name)
                    _require(all(item["path"] != path for item in self.providers.values()),
                             "Managed Mihomo rule provider path collides with an approved provider")
                    self.providers[name] = {"path": path, "group": group, "probe_domains": ()}

    def provider(self, name):
        _require(isinstance(name, str) and name in self.providers, "Mihomo provider is outside the allowlist")
        return self.providers[name]

    def require_controller(self):
        _require(self.controller is not None, "Mihomo controller has not been configured")

    def supports_subscriptions(self):
        if self.managed:
            return self.policy.get("allow_install") is True
        return bool(self.subscription_groups and self.controller)


def _inventory(host):
    exists = host.binary.exists()
    binary = host.binary
    if not exists and binary == MANAGED_BINARY and Path("/usr/bin/mihomo").exists():
        binary = Path("/usr/bin/mihomo")
        exists = True
    providers = []
    can_create = bool(host.allow_provider_create and host.controller and exists)
    config = _yaml_object(_host_config(host)) if host.providers or can_create else {}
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
        exits = (_adopted_subscription_exits(host, host.subscription_state, strict=False)
                 if host.subscription_groups else _subscription_exits(host.subscription_state, strict=False))
        for name in sorted(host.subscription_state["subscriptions"]):
            labels = exits.get(name, [])
            subscriptions.append({"name": name, "exits": labels[:30], "exit_count": len(labels)})
    result = {"version": _version(binary) if exists else "", "installed": exists, "providers": providers,
              "subscriptions_managed": host.supports_subscriptions(),
              "subscription_groups": list(host.subscription_groups),
              "subscriptions": subscriptions, "route": host.subscription_state["route"],
              "subscription_automatic_supported": bool(host.supports_subscriptions()
                                                       and (host.managed or host.subscription_select_group)),
              "subscription_automatic": "failover_order" in host.subscription_state,
              "exit_groups": _exit_groups(host) if exists and host.controller else [],
              "provider_creation_enabled": can_create,
              "provider_create_groups": _provider_create_groups(config) if can_create else [],
              "provider_create_fake_ip": can_create and _provider_fake_ip_supported(config)}
    if host.subscription_select_group:
        ready, selection = _dedicated_subscription_status(host)
        result.update({"subscription_dedicated_group": host.subscription_select_group,
                       "subscription_dedicated_ready": ready, "subscription_dedicated_selection": selection})
    return result


def _public_proxy_name(name):
    return (isinstance(name, str) and GROUP_PATTERN.fullmatch(name) and name == name.strip()
            and not re.search(r"[/?#@=&:]", name))


def _fallback_catalog(host, config, proxies):
    if host.managed or not host.controller:
        return {}
    groups = config.get("proxy-groups") or []
    if not isinstance(groups, list):
        return {}
    static_names = sorted({item["name"] for item in (config.get("proxies") or [])
                           if isinstance(item, dict) and _public_proxy_name(item.get("name"))
                           and not item.get("dialer-proxy")
                           and (proxies.get(item["name"]) or {}).get("type") in SUBSCRIPTION_TYPES})
    reserved = _dedicated_groups(host.subscription_state)
    result = {}
    for group in groups:
        if not isinstance(group, dict):
            continue
        name, members = group.get("name"), group.get("proxies")
        if (group.get("type") != "fallback" or not _public_proxy_name(name) or name in reserved
                or any(group.get(key) for key in ("include-all", "include-all-proxies", "include-all-providers",
                                                "filter", "exclude-filter", "exclude-type"))
                or not isinstance(members, list) or not 1 <= len(members) <= 128
                or not all(_public_proxy_name(member) for member in members)
                or len(set(members)) != len(members)):
            continue
        live = proxies.get(name) or {}
        order = live.get("all")
        if live.get("type") != "Fallback" or not isinstance(order, list) or order[:len(members)] != members:
            continue
        suffix = order[len(members):]
        result[name] = (members, suffix, [proxy for proxy in static_names if proxy not in members and proxy not in suffix])
    return result


def _exit_groups(host):
    try:
        proxies = _object(_controller_request(host.controller, "GET", "/proxies").get("proxies"))
        entries = host.subscription_state["subscriptions"]
        providers = (_object(_controller_request(host.controller, "GET", "/providers/proxies").get("providers"))
                     if entries else {})
    except ValueError:
        return []
    try:
        config = _yaml_object(_host_config(host))
    except (ValueError, OSError):
        config = {}
    catalog = _fallback_catalog(host, config, proxies)
    safe_labels, subscribed = {}, {}
    for name in entries:
        provider = providers.get(SUBSCRIPTION_PROVIDER_PREFIX + name) or {}
        for index, row in enumerate(provider.get("proxies") or [], 1):
            if isinstance(row, dict) and row.get("type") in SUBSCRIPTION_TYPES and isinstance(row.get("name"), str):
                key = row["name"]
                safe_labels[key] = f"{name} · {row['type']} {index}"
                subscribed[key] = row

    def label(name, index):
        if name in safe_labels:
            return safe_labels[name]
        if name.startswith("[NX ") or any(name.startswith(f"[{sub}] ") for sub in entries):
            return f"VPN {index + 1}"
        if len(name) <= 128 and name.isprintable() and not re.search(r"[/?#@=&:]", name):
            return name
        return f"VPN {index + 1}"

    def group_members(group):
        return [name for name in (group.get("all") or []) if isinstance(name, str)]

    result, listed = [], set()
    configured_groups = config.get("proxy-groups") or []
    fallbacks = [group["name"] for group in configured_groups if isinstance(group, dict)
                 and group.get("type") == "fallback" and _public_proxy_name(group.get("name"))
                 and group["name"] != SUBSCRIPTION_CHAIN]
    for name in dict.fromkeys([SUBSCRIPTION_FALLBACK, SUBSCRIPTION_GROUP, *host.subscription_groups, *fallbacks]):
        group = proxies.get(name) or {}
        if group.get("type") not in {"Fallback", "Selector", "URLTest", "LoadBalance"}:
            continue
        ordered, active = group_members(group), group.get("now")
        test_url = group.get("testUrl")
        if name == SUBSCRIPTION_GROUP and SUBSCRIPTION_CHAIN in ordered and "failover_order" in host.subscription_state:
            chain = proxies.get(SUBSCRIPTION_CHAIN) or {}
            ordered = [*group_members(chain), *[item for item in ordered if item != SUBSCRIPTION_CHAIN]]
            if active == SUBSCRIPTION_CHAIN:
                active = chain.get("now")
        members = []
        active_label = ""
        for index, item in enumerate(ordered):
            member = proxies.get(item) or subscribed.get(item) or {}
            health = (member.get("extra") or {}).get(test_url) or {}
            alive = health.get("alive") if health.get("history") else None
            public = label(item, index)
            members.append({"name": public, "alive": alive if type(alive) is bool else None})
            if item == active:
                active_label = public
        listed.update(ordered)
        row = {"name": name, "type": group["type"], "active": active_label, "members": members}
        if name in catalog:
            configured, _, available = catalog[name]
            row.update(editable=True, configured=configured, available=available)
        result.append(row)
    standalone = []
    for name, proxy in sorted(proxies.items()):
        if (not isinstance(proxy, dict) or proxy.get("type") not in SUBSCRIPTION_TYPES
                or name in listed or name in safe_labels or name.startswith("[NX ")
                or any(name.startswith(f"[{sub}] ") for sub in entries)):
            continue
        alive = proxy.get("alive") if proxy.get("history") else None
        standalone.append({"name": label(name, len(standalone)), "alive": alive if type(alive) is bool else None})
    if standalone:
        result.append({"name": "standalone", "type": "Standalone", "active": "", "members": standalone})
    return result


def _target_revision(host):
    return _digest(_json_bytes({
        "config_path": str(host.config), "binary": str(host.binary),
        "home": str(host.home), "controller": host.controller,
    }))


def _domain_rule(args):
    kind = args.get("domain_type")
    _require(kind in ("DOMAIN", "DOMAIN-SUFFIX") and isinstance(args.get("domain"), str),
             "Use DOMAIN or DOMAIN-SUFFIX for the new rule")
    return f"{kind},{_domain(args['domain'].strip())}"


def _same_domain_rule(existing, requested):
    kind, _, value = existing.partition(",")
    if kind.strip().upper() != requested.partition(",")[0]:
        return False
    try:
        return _domain_rule({"domain_type": kind.strip().upper(), "domain": value}) == requested
    except ValueError:
        return False


def _plan_rules(host, args, *, append_domain=False):
    host.require_controller()
    name = args["provider"]
    spec = host.provider(name)
    config = _host_config(host)
    _validate_wiring(_yaml_object(config), host.home, name, spec)
    original, metadata = _read(spec["path"])
    before = _provider_rules(original)
    requested = ""
    if append_domain:
        requested = _domain_rule(args)
        rules = before if any(_same_domain_rule(line, requested) for line in before) else [*before, requested]
        _rules(rules, canonical=False)
    else:
        rules = _rules(args["rules"])
    revision_data = {
        "name": name, "group": spec["group"], "path": str(spec["path"]),
        "config": _digest(config), "before": _digest(original), "rules": rules,
        "target": _target_revision(host),
    }
    if append_domain:
        revision_data["add_domain"] = requested
    revision = _digest(_json_bytes(revision_data))
    old_set, new_set = set(before), set(rules)
    plan = {
        "revision": revision,
        "summary": {"provider": name, "group": spec["group"], "rules": rules,
                    "added": [item for item in rules if item not in old_set],
                    "removed": [item for item in before if item not in new_set]},
    }
    if append_domain:
        plan["summary"]["rule"] = requested
    return plan, original, metadata, _digest(config)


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
        raise MihomoRecoveryError("Mihomo transaction outcome needs recovery", transaction["token"]) from error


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


def _apply_rules(host, args, *, append_domain=False):
    preview, original, metadata, config = _plan_rules(host, args, append_domain=append_domain)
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
            raise MihomoRecoveryError("Mihomo rules apply failed; automatic rollback needs recovery",
                                      transaction["token"]) from rollback_error
        raise ValueError("Mihomo rules apply failed; previous provider restored") from error
    _finish_transaction(transaction, "applied")
    return {"token": transaction["token"], "revision": _digest(candidate), "changed": True}


def _created_provider_state():
    path = STATE_DIR / "created-rule-providers.json"
    try:
        raw, _ = _read(path, private=True)
    except FileNotFoundError:
        return {}, None
    state = _object(json.loads(raw))
    _require(all(CREATED_PROVIDER_NAME.fullmatch(name) and group in ("DIRECT", "PROXY", SUBSCRIPTION_GROUP)
                 for name, group in state.items()), "Invalid managed Mihomo rule provider inventory")
    return state, raw


def _created_provider_path(host, name):
    _require(isinstance(name, str) and CREATED_PROVIDER_NAME.fullmatch(name),
             "Invalid Mihomo rule provider name")
    return _path(host.home / CREATED_PROVIDER_DIRECTORY / (name + ".yaml"))


def _provider_create_groups(config):
    groups = config.get("proxy-groups")
    groups = groups if isinstance(groups, list) else []
    available = ["DIRECT"]
    for name, kinds in (("PROXY", {"fallback"}), (SUBSCRIPTION_GROUP, {"select", "fallback"})):
        matches = [group for group in groups if isinstance(group, dict) and group.get("name") == name]
        if len(matches) == 1 and matches[0].get("type") in kinds:
            available.append(name)
    return available


def _terminal_match(rules):
    _require(isinstance(rules, list) and rules and all(isinstance(rule, str) for rule in rules),
             "Mihomo requires an ordered rule list ending in MATCH")
    _require([i for i, rule in enumerate(rules) if rule.partition(",")[0].strip().upper() == "MATCH"]
             == [len(rules) - 1], "Mihomo requires exactly one terminal MATCH rule")
    return len(rules) - 1


def _provider_fake_ip_supported(config):
    dns = config.get("dns")
    if (not isinstance(dns, dict) or dns.get("enable") is not True
            or dns.get("enhanced-mode") != "fake-ip" or dns.get("fake-ip-filter-mode") != "rule"):
        return False
    try:
        _terminal_match(dns.get("fake-ip-filter"))
    except ValueError:
        return False
    return True


def _provider_create_config(raw, name, group, path, fake_ip):
    # Use YAML locations to add only the new fields, then compare the full parsed
    # result to the intended edits. Existing rules, comments and groups stay put.
    source = raw.decode("utf-8")
    try:
        _require(not any(isinstance(event, yaml.AliasEvent) or getattr(event, "anchor", None)
                         for event in yaml.parse(source)), "Creating a Mihomo rule provider requires YAML without aliases")
        root = yaml.compose(source, Loader=yaml.SafeLoader)
    except yaml.YAMLError as error:
        raise ValueError("Invalid Mihomo YAML for rule provider creation") from error
    _require(isinstance(root, yaml.MappingNode), "Invalid Mihomo configuration")
    document = _yaml_object(raw)
    position = _terminal_match(document.get("rules"))
    spec = {"type": "file", "behavior": "classical", "format": "yaml", "path": path}
    edits = []

    def insert_mapping(node, key, value):
        _require(isinstance(node, yaml.MappingNode), "Invalid Mihomo YAML mapping")
        encoded = json.dumps(value, ensure_ascii=False)
        if node.flow_style:
            at = node.value[0][0].start_mark.index if node.value else node.start_mark.index + 1
            suffix = ", " if node.value else ""
            edits.append((at, json.dumps(key) + ": " + encoded + suffix))
        else:
            _require(node.value, "Invalid empty Mihomo YAML mapping")
            mark = node.value[0][0].start_mark
            edits.append((mark.index, key + ": " + encoded + "\n" + " " * mark.column))

    def insert_sequence(node, index, value):
        _require(isinstance(node, yaml.SequenceNode) and index < len(node.value),
                 "Invalid Mihomo YAML rule sequence")
        at = node.value[index].start_mark.index
        encoded = json.dumps(value, ensure_ascii=False)
        if node.flow_style:
            edits.append((at, encoded + ", "))
        else:
            line = source.rfind("\n", 0, at) + 1
            prefix = source[line:at]
            _require(re.fullmatch(r" *- +", prefix), "Unsupported Mihomo YAML rule indentation")
            edits.append((line, prefix + encoded + "\n"))

    providers = _yaml_entry(root, "rule-providers")
    if providers is None:
        insert_mapping(root, "rule-providers", {name: spec})
    else:
        insert_mapping(providers, name, spec)
    document.setdefault("rule-providers", {})[name] = spec
    rule = f"RULE-SET,{name},{group}"
    insert_sequence(_yaml_entry(root, "rules"), position, rule)
    document["rules"].insert(position, rule)
    if fake_ip:
        _require(_provider_fake_ip_supported(document), "Fake-IP rule creation requires Mihomo DNS rule mode")
        filters = document["dns"]["fake-ip-filter"]
        dns_rule = f"RULE-SET,{name},fake-ip"
        insert_sequence(_yaml_entry(_yaml_entry(root, "dns"), "fake-ip-filter"), len(filters) - 1, dns_rule)
        filters.insert(len(filters) - 1, dns_rule)
    for start, text in sorted(edits, key=lambda edit: edit[0], reverse=True):
        source = source[:start] + text + source[start:]
    _require(_yaml_object(source) == document, "Mihomo rule provider edit changed an unrelated setting")
    return source.encode(), position + 1


def _provider_runtime(host, group, config):
    proxies = _object(_controller_request(host.controller, "GET", "/proxies").get("proxies"))
    target = _object(proxies.get(group))
    kinds = {"DIRECT": {"Direct"}, "PROXY": {"Fallback"}, SUBSCRIPTION_GROUP: {"Selector", "Fallback"}}
    _require(target.get("type") in kinds[group],
             "Running Mihomo has no matching target for the new rule provider")
    fallback = None
    if "PROXY" in _provider_create_groups(config):
        proxy = _object(proxies.get("PROXY"))
        _require(proxy.get("type") == "Fallback" and isinstance(proxy.get("all"), list)
                 and all(isinstance(name, str) for name in proxy["all"]), "Mihomo PROXY fallback is unavailable")
        fallback = proxy["all"]
    selections = {name: proxy["now"] for name, proxy in proxies.items()
                  if isinstance(proxy, dict) and proxy.get("type") == "Selector"
                  and isinstance(proxy.get("now"), str) and proxy["now"]}
    return {"fallback": fallback, "selections": selections}


def _plan_created_provider(host, args):
    _require(host.allow_provider_create, "Creating a Mihomo rule provider is outside the host policy")
    name, group = args["provider"], args["group"]
    path = _created_provider_path(host, name)
    if path.parent.exists():
        directory = path.parent.stat()
        _require(stat.S_ISDIR(directory.st_mode) and directory.st_uid == os.geteuid()
                 and stat.S_IMODE(directory.st_mode) == 0o700, "Unsafe managed Mihomo rule provider directory")
    _require(isinstance(group, str) and group in ("DIRECT", "PROXY", SUBSCRIPTION_GROUP),
             "Select an approved Mihomo target")
    _require(("domain" in args) == ("domain_type" in args), "Specify the domain and its type together")
    rule = _domain_rule(args) if "domain" in args else ""
    fake_ip = args.get("fake_ip", False)
    _require(type(fake_ip) is bool, "Invalid Fake-IP rule mode")
    _adopted_live_config(host)
    original, metadata = _read(host.config)
    document = _yaml_object(original)
    _require(group in _provider_create_groups(document), "Mihomo rule provider target does not exist")
    providers = _object(document.get("rule-providers", {}))
    all_providers = [*providers.values(), *_object(document.get("proxy-providers", {})).values()]
    configured_paths = {(host.home / entry["path"]).resolve() for entry in all_providers
                        if isinstance(entry, dict) and isinstance(entry.get("path"), str) and entry["path"]}
    _require(name not in providers and name not in host.providers and not path.exists() and not path.is_symlink()
             and path not in configured_paths and all(item["path"] != path for item in host.providers.values()),
             "Mihomo rule provider name or path already exists")
    live_providers = _object(_controller_request(host.controller, "GET", "/providers/rules").get("providers"))
    _require(name not in live_providers, "Mihomo rule provider already exists in the running configuration")
    owned, state = _created_provider_state()
    candidate, position = _provider_create_config(original, name, group, "./" + str(path.relative_to(host.home)), fake_ip)
    synchronized = _peer_routes().refresh_rules(original, candidate)
    if synchronized != candidate:
        candidate = synchronized
        position = _yaml_object(candidate)["rules"].index(f"RULE-SET,{name},{group}") + 1
    runtime = _provider_runtime(host, group, document)
    rules = [rule] if rule else []
    payload = _provider_bytes(rules)
    transaction = {
        "kind": "provider", "status": "pending", "name": name, "group": group,
        "config": _digest(original), "candidate": _digest(candidate), "target": _target_revision(host),
        "original": base64.b64encode(original).decode("ascii"),
        "mode": stat.S_IMODE(metadata.st_mode), "uid": metadata.st_uid, "gid": metadata.st_gid,
        "path": str(path), "payload": _digest(payload), "runtime": runtime,
        "owned_before": owned, "owned_after": {**owned, name: group},
        "state_before": state.decode() if state is not None else None,
        "directory_existed": path.parent.is_dir(),
    }
    summary = {"provider": name, "group": group, "rule": rule, "rules": rules, "position": position, "fake_ip": fake_ip}
    revision = _digest(_json_bytes({"intent": summary, "transaction": transaction}))
    return {"revision": revision, "summary": summary}, candidate, payload, transaction


def _set_created_provider_state(raw):
    path = STATE_DIR / "created-rule-providers.json"
    if raw is None:
        path.unlink(missing_ok=True)
        _sync_dir(STATE_DIR)
    else:
        _write(path, raw)


def _check_created_provider_rollback(host, transaction, *, pending):
    _require(host.allow_provider_create and _target_revision(host) == transaction["target"],
             "Mihomo rule provider rollback refused after target drift")
    path = _created_provider_path(host, transaction["name"])
    _require(str(path) == transaction["path"], "Mihomo rule provider rollback refused after path drift")
    before, after = transaction["config"], transaction["candidate"]
    current, metadata = _read(host.config)
    _require(_digest(current) in ({before, after} if pending else {after})
             and (stat.S_IMODE(metadata.st_mode), metadata.st_uid, metadata.st_gid) ==
             (transaction["mode"], transaction["uid"], transaction["gid"]),
             "Mihomo rule provider rollback refused after configuration drift")
    _, state = _created_provider_state()
    previous = transaction["state_before"]
    previous = previous.encode() if previous is not None else None
    committed = _json_bytes(transaction["owned_after"])
    _require(state in ({previous, committed} if pending else {committed}),
             "Mihomo rule provider rollback refused after inventory drift")
    try:
        rule, rule_metadata = _read(path, private=True)
    except FileNotFoundError:
        _require(pending, "Mihomo rule provider is missing")
    else:
        _require(_digest(rule) == transaction["payload"],
                 "Roll back changes to the created Mihomo rule list first")
        if transaction["status"] == "pending" and _digest(current) == before and state == previous:
            _require(_file_identity(rule_metadata) == transaction.get("file_identity"),
                     "Mihomo provider creation never claimed the pending rule list")
    if not pending:
        runtime = _provider_runtime(host, transaction["group"], _yaml_object(current))
        _require(runtime == transaction["runtime"], "Mihomo rule provider rollback refused after exit selection drift")
    return path, _digest(current)


def _reload_created_provider(host, transaction):
    _adopted_live_config(host)
    _controller_request(host.controller, "PUT", "/configs?force=false", b"{}")
    config = _yaml_object(_host_config(host))
    runtime = _provider_runtime(host, transaction["group"], config)
    expected = transaction["runtime"]
    _require(runtime["fallback"] == expected["fallback"], "Mihomo PROXY fallback did not preserve its original order")
    for name, choice in expected["selections"].items():
        if runtime["selections"].get(name) != choice:
            path = "/proxies/" + urllib.parse.quote(name, safe="")
            _controller_request(host.controller, "PUT", path, _json_bytes({"name": choice}))
    _require(_provider_runtime(host, transaction["group"], config) == expected,
             "Mihomo selector choices did not survive the rule provider reload")


def _file_identity(info):
    return [info.st_dev, info.st_ino]


def _remove_created_provider_directory(path, identity):
    if identity is None or not path.is_dir() or _file_identity(path.lstat()) != identity or any(path.iterdir()):
        return
    path.rmdir()
    _sync_dir(path.parent)


def _restore_created_provider(host, transaction):
    path, checksum = _check_created_provider_rollback(host, transaction, pending=True)
    original = base64.b64decode(transaction["original"], validate=True)
    _require(_digest(original) == transaction["config"], "Invalid Mihomo rule provider configuration backup")
    previous = transaction["state_before"]
    previous = previous.encode() if previous is not None else None
    if (transaction["status"] == "pending" and checksum == transaction["config"]
            and _created_provider_state()[1] == previous):
        providers = _object(_controller_request(host.controller, "GET", "/providers/rules").get("providers"))
        if transaction["name"] not in providers:
            path.unlink(missing_ok=True)
            if path.parent.is_dir():
                _sync_dir(path.parent)
            _remove_created_provider_directory(path.parent, transaction.get("directory_identity"))
            return
    if checksum != transaction["config"]:
        _write(host.config, original, transaction["mode"], (transaction["uid"], transaction["gid"]))
    _set_created_provider_state(previous)
    path.unlink(missing_ok=True)
    if path.parent.is_dir():
        _sync_dir(path.parent)
    _remove_created_provider_directory(path.parent, transaction.get("directory_identity"))
    _validate_config(host.binary, host.config, host.home)
    _reload_created_provider(host, transaction)
    providers = _object(_controller_request(host.controller, "GET", "/providers/rules").get("providers"))
    _require(transaction["name"] not in providers, "Mihomo did not remove the rolled-back rule provider")


def _apply_created_provider(host, args):
    plan, candidate, payload, transaction = _plan_created_provider(host, args)
    _require(args["revision"] == plan["revision"], "Mihomo rule provider preview is stale")
    path = Path(transaction["path"])
    _validate_config(host.binary, host.config, host.home)
    transaction["token"] = secrets.token_hex(16)
    _store_transaction(transaction, begin=True)
    commit_started = False
    try:
        if not transaction["directory_existed"]:
            path.parent.mkdir(mode=0o700)
            transaction["directory_identity"] = _file_identity(path.parent.lstat())
            _store_transaction(transaction)
        info = path.parent.stat()
        _require(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700,
                 "Unsafe managed Mihomo rule provider directory")
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        with os.fdopen(os.open(path, flags, 0o600), "wb") as destination:
            transaction["file_identity"] = _file_identity(os.fstat(destination.fileno()))
            _store_transaction(transaction)
            destination.write(payload)
            destination.flush()
            os.fsync(destination.fileno())
        _sync_dir(path.parent)
        with tempfile.TemporaryDirectory(prefix=".nx-rule-validation-", dir=host.config.parent) as stage:
            temporary = Path(stage) / "config.yaml"
            _write(temporary, candidate)
            _validate_config(host.binary, temporary, host.home)
        _require(_digest(_host_config(host)) == transaction["config"] and
                 _created_provider_state()[0] == transaction["owned_before"] and
                 _provider_runtime(host, transaction["group"], _yaml_object(_host_config(host))) == transaction["runtime"],
                 "Mihomo configuration changed during rule provider creation")
        commit_started = True
        _write(host.config, candidate, transaction["mode"], (transaction["uid"], transaction["gid"]))
        _set_created_provider_state(_json_bytes(transaction["owned_after"]))
        _reload_created_provider(host, transaction)
        _check_runtime(host.controller, transaction["name"], {"group": transaction["group"]}, len(plan["summary"]["rules"]))
    except (ValueError, OSError) as error:
        try:
            if commit_started:
                _restore_created_provider(host, transaction)
            else:
                if "file_identity" in transaction:
                    info = path.lstat()
                    _require(stat.S_ISREG(info.st_mode) and _file_identity(info) == transaction["file_identity"],
                             "Pending Mihomo rule provider no longer belongs to this operation")
                    path.unlink()
                    _sync_dir(path.parent)
                _remove_created_provider_directory(path.parent, transaction.get("directory_identity"))
            _finish_transaction(transaction, "rolled_back")
        except (ValueError, OSError) as rollback_error:
            raise MihomoRecoveryError("Mihomo rule provider creation failed; rollback needs recovery",
                                      transaction["token"]) from rollback_error
        raise ValueError("Mihomo rule provider creation failed; previous configuration restored") from error
    _finish_transaction(transaction, "applied")
    return {"token": transaction["token"], "revision": transaction["candidate"], "changed": True}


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
    _require({"route", "subscriptions"} <= set(state) <= {"route", "subscriptions", "dedicated_group", "failover_order"}
             and state["route"] in ("direct", "vpn")
             and ("dedicated_group" not in state or state["dedicated_group"] == SUBSCRIPTION_GROUP),
             "Invalid Mihomo subscription state")
    entries = _object(state["subscriptions"])
    _require(len(entries) <= SUBSCRIPTION_LIMIT and (entries or state["route"] == "direct"),
             "Invalid Mihomo subscription state")
    _validate_failover_order(state)
    for name, entry in entries.items():
        _require(NAME_PATTERN.fullmatch(name) and isinstance(entry, dict) and set(entry) == {"url", "digest"}
                 and isinstance(entry["digest"], str) and DIGEST_PATTERN.fullmatch(entry["digest"]),
                 "Invalid Mihomo subscription state")
        _subscription_url(entry["url"])
    return state


def _validate_failover_order(state):
    if "failover_order" in state:
        order = state["failover_order"]
        _require(isinstance(order, list) and all(isinstance(name, str) for name in order)
                 and len(order) == len(state["subscriptions"]) and set(order) == set(state["subscriptions"]),
                 "Invalid Mihomo subscription failover order")


def _dedicated_groups(state):
    if not state.get("dedicated_group"):
        return {}
    members = [SUBSCRIPTION_FALLBACK]
    if "failover_order" not in state:
        selector = {"name": SUBSCRIPTION_GROUP, "type": "select", "proxies": members}
        if state["route"] == "vpn":
            selector["use"] = [SUBSCRIPTION_PROVIDER_PREFIX + name for name in sorted(state["subscriptions"])]
        return {SUBSCRIPTION_GROUP: selector}
    inner = _subscription_failover_group(SUBSCRIPTION_CHAIN, state["failover_order"])
    if state["route"] == "vpn":
        members.insert(0, SUBSCRIPTION_CHAIN)
    outer = {"name": SUBSCRIPTION_GROUP, "type": "fallback", **SUBSCRIPTION_CHECK, "proxies": members}
    return {SUBSCRIPTION_GROUP: outer, SUBSCRIPTION_CHAIN: inner}


def _subscription_failover_group(name, order):
    group = {"name": name, "type": "fallback", "empty-fallback": "REJECT", **SUBSCRIPTION_CHECK}
    if order:
        group["use"] = [SUBSCRIPTION_PROVIDER_PREFIX + item for item in order]
    else:
        group["proxies"] = ["REJECT"]
    return group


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
    if "failover_order" in state:
        config["proxy-groups"] = [_subscription_failover_group(SUBSCRIPTION_GROUP, state["failover_order"])]
    else:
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


def _adopted_provider(name, entry):
    return {
        "type": "file",
        "path": f"./{ADOPTED_SUBSCRIPTION_DIRECTORY}/{entry['digest']}.data",
        "exclude-type": SUBSCRIPTION_EXCLUSIONS,
        "override": {"additional-prefix": f"[NX {name}] "},
    }


def _adopted_live_config(host):
    host.require_controller()
    pid = _systemctl("show", "--property=MainPID", "--value", "mihomo.service").stdout.strip()
    _require(pid.isdigit() and int(pid) > 1, "Mihomo service is not running")
    process = Path("/proc") / pid.decode("ascii")
    _require(process.stat().st_uid == 0, "Existing Mihomo subscription management requires a root service")
    args = process.joinpath("cmdline").read_bytes().rstrip(b"\0").split(b"\0")
    paths = {}
    for flag in (b"-d", b"-f"):
        if flag in args:
            index = args.index(flag) + 1
            _require(index < len(args) and args.count(flag) == 1, "Invalid running Mihomo configuration arguments")
            paths[flag] = Path(os.fsdecode(args[index]))
    _require(paths.get(b"-d") == host.home and paths.get(b"-f", host.home / "config.yaml") == host.config,
             "Running Mihomo config does not match the approved subscription policy")


def _adopted_layout(host, raw, before, after):
    document = _yaml_object(raw)
    providers = document.get("proxy-providers", {})
    _require(isinstance(providers, dict) and all(isinstance(key, str) for key in providers),
             "Invalid existing Mihomo proxy providers")
    owned = {SUBSCRIPTION_PROVIDER_PREFIX + name: _adopted_provider(name, entry)
             for name, entry in before["subscriptions"].items()}
    _require({name: value for name, value in providers.items() if name.startswith(SUBSCRIPTION_PROVIDER_PREFIX)} == owned,
             "Mihomo subscription providers collide or have changed")
    updated = {name: value for name, value in providers.items() if name not in owned}
    updated.update({SUBSCRIPTION_PROVIDER_PREFIX + name: _adopted_provider(name, entry)
                    for name, entry in sorted(after["subscriptions"].items())})
    desired = sorted(name for name in updated if name.startswith(SUBSCRIPTION_PROVIDER_PREFIX)) if after["route"] == "vpn" else []
    previous = sorted(owned) if before["route"] == "vpn" else []
    groups = document.get("proxy-groups")
    _require(isinstance(groups, list), "Existing Mihomo has no approved selector groups")
    dedicated = host.subscription_select_group
    owned_groups = _dedicated_groups(before)
    updated_groups = _dedicated_groups(after)
    reserved = {SUBSCRIPTION_GROUP, SUBSCRIPTION_CHAIN}
    replacements = {}
    if dedicated:
        proxies = document.get("proxies") or []
        _require(isinstance(proxies, list) and all(isinstance(item, dict) for item in proxies),
                 "Invalid Mihomo proxy configuration")
        _require(not reserved.intersection(providers) and all(item.get("name") not in reserved for item in proxies),
                 "The dedicated NX-VPN group name collides with an existing proxy")
    changes = {}
    seen = set()
    fallback = False
    for group in groups:
        item = _object(group)
        name = item.get("name")
        _require(isinstance(name, str) and name not in seen, "Invalid or duplicate Mihomo group")
        seen.add(name)
        if dedicated and name == SUBSCRIPTION_FALLBACK:
            _require(item.get("type") == "fallback", "Dedicated NX-VPN requires an existing PROXY fallback group")
            fallback = True
        _require(not item.get("include-all") and not item.get("include-all-providers"),
                 "Automatic Mihomo provider inclusion is incompatible with scoped subscriptions")
        current = item.get("use", [])
        _require(isinstance(current, list) and all(isinstance(value, str) for value in current),
                 "Invalid Mihomo provider references")
        attached = sorted(value for value in current if value.startswith(SUBSCRIPTION_PROVIDER_PREFIX))
        if dedicated and name in reserved:
            _require(name in owned_groups, "The dedicated NX-VPN group already exists outside the addon")
            if name == SUBSCRIPTION_GROUP and "failover_order" not in before:
                # Older releases could explicitly render an empty use list.
                item = {key: sorted(value) if key == "use" else value
                        for key, value in item.items() if key != "use" or value}
            _require(item == owned_groups[name], "The dedicated NX-VPN group has been changed outside the addon")
            _require(name in updated_groups, "The dedicated NX-VPN group cannot be removed by subscription edits")
            if updated_groups[name] != item:
                replacements[name] = updated_groups[name]
            continue
        approved = name in host.subscription_groups
        _require(attached == (previous if approved else []), "Mihomo subscription group membership has changed")
        if approved:
            _require(item.get("type") == "select", "Only approved existing Mihomo selectors support subscriptions")
            if attached != desired:
                changes[name] = [value for value in current if not value.startswith(SUBSCRIPTION_PROVIDER_PREFIX)] + desired
    if dedicated:
        _require(fallback, "Dedicated NX-VPN requires an existing PROXY fallback group")
        _require(owned_groups.keys() <= seen, "The dedicated NX-VPN group is missing")
    else:
        _require(set(host.subscription_groups) <= seen, "A Mihomo subscription selector does not exist")
    additions = [group for name, group in updated_groups.items() if name not in seen]
    return document, providers, updated, changes, replacements, additions


def _yaml_entry(node, key):
    matches = [value for name, value in node.value if isinstance(name, yaml.ScalarNode) and name.value == key]
    _require(len(matches) <= 1, "Duplicate Mihomo configuration key")
    return matches[0] if matches else None


def _adopted_candidate(host, raw, before, after):
    document, providers, updated, changes, replacements, additions = _adopted_layout(host, raw, before, after)
    if providers == updated and not changes and not replacements and not additions:
        return raw
    # Keep untouched YAML bytes and ordering. This also preserves operator comments outside edited fields.
    source = raw.decode("utf-8")
    _require(not any(isinstance(event, yaml.AliasEvent) or getattr(event, "anchor", None)
                     for event in yaml.parse(source)), "Mihomo subscription edits require configuration without YAML aliases")
    root = yaml.compose(source, Loader=yaml.SafeLoader)
    _require(isinstance(root, yaml.MappingNode), "Invalid Mihomo configuration for subscription editing")
    if providers != updated:
        document["proxy-providers"] = updated
    for group in document["proxy-groups"]:
        if group["name"] in changes:
            group["use"] = changes[group["name"]]
    edits = []

    def end_index(node):
        if isinstance(node, yaml.MappingNode) and not node.flow_style and node.value:
            return end_index(node.value[-1][1])
        if isinstance(node, yaml.SequenceNode) and not node.flow_style and node.value:
            return end_index(node.value[-1])
        return node.end_mark.index

    def replace(target, value):
        edits.append((target.start_mark.index, end_index(target), json.dumps(value, ensure_ascii=False)))

    def insert(mapping, key, value):
        if mapping.flow_style:
            at = end_index(mapping.value[-1][1]) if mapping.value else mapping.start_mark.index + 1
            prefix = ", " if mapping.value else ""
            edits.append((at, at, prefix + json.dumps(key) + ": " + json.dumps(value, ensure_ascii=False)))
            return
        _require(mapping.value, "Invalid Mihomo mapping for subscription editing")
        mark = mapping.value[0][0].start_mark
        edits.append((mark.index, mark.index, f"{key}: {json.dumps(value, ensure_ascii=False)}\n" + " " * mark.column))

    if providers != updated:
        field = _yaml_entry(root, "proxy-providers")
        if field is None:
            insert(root, "proxy-providers", updated)
        else:
            replace(field, updated)
    groups = _yaml_entry(root, "proxy-groups")
    _require(isinstance(groups, yaml.SequenceNode) and len(groups.value) == len(document["proxy-groups"]),
             "Invalid Mihomo group structure")
    for index, (node, group) in enumerate(zip(groups.value, document["proxy-groups"])):
        if group["name"] in replacements:
            updated_group = replacements[group["name"]]
            replace(node, updated_group)
            document["proxy-groups"][index] = updated_group
            continue
        if group["name"] not in changes:
            continue
        _require(isinstance(node, yaml.MappingNode), "Invalid Mihomo selector structure")
        if node.flow_style:
            replace(node, group)
        else:
            entry = _yaml_entry(node, "use")
            if entry is None:
                insert(node, "use", group["use"])
            else:
                replace(entry, group["use"])
    if additions:
        encoded = [json.dumps(addition, ensure_ascii=False) for addition in additions]
        after_last = end_index(groups.value[-1])
        if groups.flow_style:
            edits.append((after_last, after_last, ", " + ", ".join(encoded)))
        else:
            prefix = " " * groups.start_mark.column + "- "
            line = "".join(prefix + item + "\n" for item in encoded)
            if source[after_last - 1] == "\n":
                edits.append((after_last, after_last, line))
            else:
                newline = source.find("\n", after_last)
                at = newline + 1 if newline != -1 else len(source)
                edits.append((at, at, line if newline != -1 else "\n" + line))
        document["proxy-groups"].extend(additions)
    for start, end, value in sorted(edits, reverse=True):
        if end > start and source[end - 1] == "\n":
            value += "\n"
        source = source[:start] + value + source[end:]
    candidate = source.encode()
    _require(_yaml_object(candidate) == document, "Mihomo subscription edit changed an unrelated setting")
    return candidate


def _fallback_config(raw, name, members):
    source = raw.decode()
    try:
        _require(not any(isinstance(event, yaml.AliasEvent) or getattr(event, "anchor", None)
                         for event in yaml.parse(source)), "Mihomo group editing requires YAML without aliases")
        root = yaml.compose(source, Loader=yaml.SafeLoader)
    except yaml.YAMLError as error:
        raise ValueError("Invalid Mihomo YAML") from error
    _require(isinstance(root, yaml.MappingNode), "Invalid Mihomo group configuration")
    groups = _yaml_entry(root, "proxy-groups")
    _require(isinstance(groups, yaml.SequenceNode) and all(isinstance(group, yaml.MappingNode) for group in groups.value),
             "Invalid Mihomo group configuration")
    matches = []
    for group in groups.value:
        label = _yaml_entry(group, "name")
        if isinstance(label, yaml.ScalarNode) and label.value == name:
            matches.append(group)
    _require(len(matches) == 1, "Expected one existing Mihomo group")
    field = _yaml_entry(matches[0], "proxies")
    _require(isinstance(field, yaml.SequenceNode) and field.value, "Expected an existing list of Mihomo proxies")
    first = field.start_mark.index
    last = field.end_mark.index if field.flow_style else field.value[-1].end_mark.index
    encoded = json.dumps(members, ensure_ascii=False)
    if not field.flow_style:
        # Replace the block list in place. Keep the existing field header and inline comment.
        line_start = source.rfind("\n", 0, first) + 1
        prefix = source[line_start:first]
        _require(not prefix.strip(), "Unsupported Mihomo group indentation")
        encoded = "\n".join(("- " if index == 0 else prefix + "- ") + json.dumps(member, ensure_ascii=False)
                            for index, member in enumerate(members))
    candidate = (source[:first] + encoded + source[last:]).encode()
    expected = _yaml_object(raw)
    for group in expected["proxy-groups"]:
        if group.get("name") == name:
            group["proxies"] = members
            break
    _require(_yaml_object(candidate) == expected, "Editing a Mihomo group changed an unrelated setting")
    return candidate


def _fallback_runtime(proxies):
    return {
        "groups": {name: {"all": group["all"], "fixed": group.get("fixed") or ""}
                   for name, group in proxies.items() if isinstance(group, dict)
                   and group.get("type") == "Fallback" and isinstance(group.get("all"), list)},
        "selections": {name: group["now"] for name, group in proxies.items() if isinstance(group, dict)
                       and group.get("type") == "Selector" and isinstance(group.get("now"), str) and group["now"]},
    }


def _fallback_proxies(host):
    return _object(_controller_request(host.controller, "GET", "/proxies").get("proxies"))


def _plan_fallback(host, args):
    _require(not host.managed, "Select an existing operator-managed Mihomo group")
    name, members = args["group"], args["members"]
    _require(_public_proxy_name(name) and isinstance(members, list) and 1 <= len(members) <= 128
             and all(_public_proxy_name(member) for member in members) and len(set(members)) == len(members),
             "Invalid Mihomo group or member list")
    _adopted_live_config(host)
    original, info = _read(host.config)
    proxies = _fallback_proxies(host)
    catalog = _fallback_catalog(host, _yaml_object(original), proxies)
    _require(name in catalog, "Select an existing editable Mihomo fallback group")
    before, suffix, available = catalog[name]
    _require(set(members) <= set(before) | set(available), "Choose exits already configured in Mihomo")
    runtime = _fallback_runtime(proxies)
    fixed = runtime["groups"][name]["fixed"]
    _require(not fixed or fixed in members or fixed in suffix, "Return the Mihomo group to automatic selection before removing its pinned exit")
    candidate = _fallback_config(original, name, members) if before != members else original
    summary = {"group": name, "before": before, "after": members}
    transaction = {
        "kind": "fallback_members", "status": "pending", "target": _target_revision(host),
        "group": name, "before": _digest(original), "after": _digest(candidate), "runtime": runtime,
        "members_after": members + suffix, "mode": stat.S_IMODE(info.st_mode), "uid": info.st_uid, "gid": info.st_gid,
    }
    return {"revision": _digest(_json_bytes(transaction)), "summary": summary}, original, candidate, transaction


def _fallback_expected(transaction, after):
    old = transaction["runtime"]
    if not after:
        return old
    name = transaction["group"]
    group = {**old["groups"][name], "all": transaction["members_after"]}
    return {**old, "groups": {**old["groups"], name: group}}


def _fallback_reload(host, expected):
    _adopted_live_config(host)
    _controller_request(host.controller, "PUT", "/configs?force=false", b"{}")
    current = _fallback_proxies(host)
    for name, choice in expected["selections"].items():
        group = _object(current.get(name))
        _require(group.get("type") == "Selector" and choice in group.get("all", []),
                 "Mihomo lost an existing selector choice")
        if group.get("now") != choice:
            _controller_request(host.controller, "PUT", "/proxies/" + urllib.parse.quote(name, safe=""),
                                _json_bytes({"name": choice}))
    for name, entry in expected["groups"].items():
        group = _object(current.get(name))
        _require(group.get("type") == "Fallback" and group.get("all") == entry["all"],
                 "Mihomo did not load the expected fallback order")
        if (group.get("fixed") or "") != entry["fixed"]:
            path = "/proxies/" + urllib.parse.quote(name, safe="")
            if entry["fixed"]:
                _controller_request(host.controller, "PUT", path, _json_bytes({"name": entry["fixed"]}))
            else:
                _controller_request(host.controller, "DELETE", path)
    _require(_fallback_runtime(_fallback_proxies(host)) == expected, "Mihomo did not preserve its existing exit choices")


def _check_fallback_rollback(host, transaction, *, pending):
    _require(not host.managed and _target_revision(host) == transaction["target"],
             "Mihomo fallback rollback refused after target drift")
    _adopted_live_config(host)
    raw, info = _read(host.config)
    checksum = _digest(raw)
    accepted = {transaction["after"]}
    if pending:
        accepted.add(transaction["before"])
    _require(checksum in accepted and (stat.S_IMODE(info.st_mode), info.st_uid, info.st_gid) ==
             (transaction["mode"], transaction["uid"], transaction["gid"]),
             "Mihomo fallback rollback refused after configuration drift")
    if not pending:
        _require(_fallback_runtime(_fallback_proxies(host)) == _fallback_expected(transaction, True),
                 "Mihomo fallback rollback refused after exit choice drift")
    return checksum


def _restore_fallback(host, transaction):
    checksum = _check_fallback_rollback(host, transaction, pending=True)
    if checksum != transaction["before"]:
        original = _read(_adopted_config_snapshot(transaction["before"]), private=True)[0]
        _require(_digest(original) == transaction["before"], "Invalid Mihomo fallback backup")
        _write(host.config, original, transaction["mode"], (transaction["uid"], transaction["gid"]))
    if _fallback_runtime(_fallback_proxies(host)) != transaction["runtime"]:
        _fallback_reload(host, transaction["runtime"])


def _apply_fallback(host, args):
    plan, original, candidate, transaction = _plan_fallback(host, args)
    _require(args["revision"] == plan["revision"], "Mihomo fallback preview is stale")
    if original == candidate:
        return {"token": "", "changed": False}
    with tempfile.TemporaryDirectory(prefix=".nx-fallback-validation-", dir=host.config.parent) as directory:
        staged = Path(directory) / "config.yaml"
        _write(staged, candidate)
        _validate_config(host.binary, staged, host.home)
    _require(_plan_fallback(host, args)[0]["revision"] == plan["revision"], "Mihomo fallback preview is stale")
    _adopted_save_config(original)
    transaction["token"] = secrets.token_hex(16)
    _store_transaction(transaction, begin=True)
    try:
        _write(host.config, candidate, transaction["mode"], (transaction["uid"], transaction["gid"]))
        _fallback_reload(host, _fallback_expected(transaction, True))
    except (ValueError, OSError) as error:
        try:
            _restore_fallback(host, transaction)
            _finish_transaction(transaction, "rolled_back")
        except (ValueError, OSError) as restore_error:
            raise MihomoRecoveryError("Mihomo fallback change needs recovery", transaction["token"]) from restore_error
        raise ValueError("Mihomo fallback change failed; the previous configuration was restored") from error
    _finish_transaction(transaction, "applied")
    return {"token": transaction["token"], "changed": True}


def _adopted_selections(host, state=None):
    proxies = _object(_controller_request(host.controller, "GET", "/proxies").get("proxies"))
    if host.subscription_select_group:
        fallback = proxies.get(SUBSCRIPTION_FALLBACK)
        _require(isinstance(fallback, dict) and fallback.get("type") == "Fallback",
                 "Running Mihomo must use PROXY as a fallback group")
        if state is not None:
            expected = _dedicated_groups(state)
            for name in (SUBSCRIPTION_GROUP, SUBSCRIPTION_CHAIN):
                group = proxies.get(name)
                spec = expected.get(name)
                if spec is None:
                    _require(group is None, "The dedicated NX-VPN group already exists in running Mihomo")
                    continue
                kind = "Fallback" if spec["type"] == "fallback" else "Selector"
                _require(isinstance(group, dict) and group.get("type") == kind
                         and isinstance(group.get("all"), list) and group.get("now") in group["all"],
                         "Mihomo did not load the expected NX-VPN group")
                if kind == "Fallback":
                    _require(not group.get("fixed") and ("proxies" not in spec or group["all"] == spec["proxies"]),
                             "Mihomo did not load the automatic NX-VPN priority order")
                else:
                    _require(SUBSCRIPTION_FALLBACK in group["all"], "Mihomo NX-VPN has no PROXY fallback")
    return {name: proxy["now"] for name, proxy in proxies.items()
            if isinstance(proxy, dict) and proxy.get("type") == "Selector"
            and isinstance(proxy.get("now"), str) and proxy["now"]}


def _adopted_selector(host, group):
    _require(isinstance(group, str) and group in host.subscription_groups, "Mihomo selector is not approved")
    path = "/proxies/" + urllib.parse.quote(group, safe="")
    selector = _controller_request(host.controller, "GET", path)
    _require(selector.get("type") == "Selector" and isinstance(selector.get("all"), list)
             and isinstance(selector.get("now"), str) and selector["now"] in selector["all"],
             "Mihomo selector does not have an active exit")
    return path, selector


def _dedicated_subscription_status(host):
    state = host.subscription_state
    if not state.get("dedicated_group") or not host.controller:
        return False, ""
    try:
        _adopted_layout(host, _read(host.config)[0], state, state)
        selected = _adopted_selections(host, state).get(host.subscription_select_group, "")
    except (KeyError, OSError, ValueError):
        return False, ""
    if selected == SUBSCRIPTION_FALLBACK:
        return True, SUBSCRIPTION_FALLBACK
    for name in state["subscriptions"]:
        if selected.startswith(f"[NX {name}] "):
            return True, f"VPN: {name}"
    return True, ""


def _change_adopted_selector(host, group, selection):
    path, selector = _adopted_selector(host, group)
    _require(selection in selector["all"], "Requested Mihomo exit is not in the selector")
    if selector["now"] != selection:
        _controller_request(host.controller, "PUT", path, _json_bytes({"name": selection}))
        _require(_adopted_selector(host, group)[1]["now"] == selection, "Mihomo did not confirm selected exit")


def _adopted_selection(host, state, args):
    name, group, index = args.get("name"), args.get("group"), args.get("exit")
    if args["action"] == "fallback":
        _require(group and group == host.subscription_select_group == state.get("dedicated_group"),
                 "Returning to PROXY requires the addon-owned NX-VPN selector")
        _, selector = _adopted_selector(host, group)
        _require(SUBSCRIPTION_FALLBACK in selector["all"], "PROXY is not available in the dedicated NX-VPN selector")
        return {"group": group, "before": selector["now"], "after": SUBSCRIPTION_FALLBACK}, SUBSCRIPTION_FALLBACK
    _require(isinstance(name, str) and name in state["subscriptions"] and state["route"] == "vpn",
             "Put the subscription exits in the approved Mihomo groups first")
    _require(type(index) is int and 1 <= index <= 30, "Invalid Mihomo subscription exit")
    _, selector = _adopted_selector(host, group)
    providers = _object(_controller_request(host.controller, "GET", "/providers/proxies").get("providers"))
    provider = _object(providers.get(SUBSCRIPTION_PROVIDER_PREFIX + name))
    rows = provider.get("proxies")
    _require(provider.get("vehicleType") == "File" and isinstance(rows, list) and index <= len(rows),
             "Mihomo subscription exit is unavailable")
    row = _object(rows[index - 1])
    selected, protocol = row.get("name"), row.get("type")
    _require(isinstance(selected, str) and selected.startswith(f"[NX {name}] ") and len(selected) <= 1024
             and isinstance(protocol, str) and protocol in SUBSCRIPTION_TYPES
             and selected in selector["all"], "Mihomo subscription exit is not in the approved selector")
    return {"group": group, "before": selector["now"], "after": selected}, f"{protocol} {index}"


def _adopted_sources(host, state):
    folder = _path(host.home / ADOPTED_SUBSCRIPTION_DIRECTORY)
    if state["subscriptions"]:
        folder.mkdir(mode=0o700, exist_ok=True)
        metadata = folder.stat()
        _require(metadata.st_uid == os.geteuid() and stat.S_IMODE(metadata.st_mode) == 0o700,
                 "Unsafe Mihomo subscription provider directory")
    for entry in state["subscriptions"].values():
        data = _read_subscription_payload(entry)
        path = folder / f"{entry['digest']}.data"
        if path.exists() or path.is_symlink():
            _require(_read(path, private=True)[0] == data, "Mihomo subscription file has changed")
        else:
            _write(path, data)


def _adopted_subscription_exits(host, state, *, strict):
    return _subscription_exits(state, strict=strict, controller=host.controller)


def _subscription_replica_fingerprint(host, state):
    value = {"groups": host.subscription_groups, "state": state}
    if host.subscription_select_group:
        value["dedicated_group"] = host.subscription_select_group
    return _digest(_json_bytes(value))


def _expected_adopted_selections(state, selections):
    if state.get("dedicated_group") and "failover_order" not in state:
        return {SUBSCRIPTION_GROUP: SUBSCRIPTION_FALLBACK, **selections}
    return {name: selection for name, selection in selections.items() if name != SUBSCRIPTION_GROUP}


def _clear_automatic_selection(controller, proxies, names):
    for name in names:
        group = _object(proxies.get(name))
        _require(group.get("type") == "Fallback", "Mihomo did not load automatic fallback")
        if group.get("fixed"):
            path = "/proxies/" + urllib.parse.quote(name, safe="")
            _controller_request(controller, "DELETE", path)


def _adopted_reload(host, expected, selections):
    _adopted_live_config(host)
    _controller_request(host.controller, "PUT", "/configs?force=false", b"{}")
    if host.subscription_select_group:
        selections = _expected_adopted_selections(expected, selections)
    current = _object(_controller_request(host.controller, "GET", "/proxies").get("proxies"))
    if "failover_order" in expected:
        _clear_automatic_selection(host.controller, current, _dedicated_groups(expected))
    for name, selection in selections.items():
        group = _object(current.get(name))
        if group.get("now") != selection:
            _require(isinstance(group.get("all"), list) and selection in group["all"],
                     "Subscription change would remove a selected Mihomo exit")
            path = "/proxies/" + urllib.parse.quote(name, safe="")
            _controller_request(host.controller, "PUT", path, _json_bytes({"name": selection}))
    loaded_selections = _adopted_selections(host, expected)
    _require(all(loaded_selections.get(name) == selection for name, selection in selections.items()),
             "Mihomo selector choices did not survive subscription reload")
    if expected["subscriptions"]:
        _adopted_subscription_exits(host, expected, strict=True)
    providers = _object(_controller_request(host.controller, "GET", "/providers/proxies").get("providers"))
    _require({name for name in providers if name.startswith(SUBSCRIPTION_PROVIDER_PREFIX)}
             == {SUBSCRIPTION_PROVIDER_PREFIX + name for name in expected["subscriptions"]},
             "Mihomo did not load the expected subscriptions")


def _plan_subscription(host, args):
    _require(host.supports_subscriptions(), "Mihomo subscriptions are not enabled in host policy")
    state = host.subscription_state
    installation = None
    if host.managed:
        installation = _owned_manifest()
        _validate_managed_installation(installation)
        _check_subscription_files(state)
    else:
        _adopted_live_config(host)
        base_config = _read(host.config)[0]
        _adopted_layout(host, base_config, state, state)
        installation = {"groups": host.subscription_groups, "config": _digest(base_config),
                        "selections": _adopted_selections(host, state)}
    entries = state["subscriptions"]
    action, name = args["action"], args.get("name", "")
    _require(isinstance(action, str) and action in {"upsert", "delete", "route", "refresh", "select", "fallback", "automatic"},
             "Invalid Mihomo subscription action")
    if action in {"select", "fallback"}:
        expected = {"action", "group"} if action == "fallback" else {"action", "name", "group", "exit"}
        _require(bool(host.subscription_groups) and set(args) - {"revision"} == expected,
                 "Mihomo exit selection requires an approved existing selector")
        selector, label = _adopted_selection(host, state, args)
        summary = {"name": name, "action": action, "route": state["route"], "subscription_count": len(entries),
                   "group": selector["group"], "exit_label": label}
        body = _json_bytes({"state": state, "target": _target_revision(host), "installation": installation,
                            "selector": selector, "exit": args.get("exit")})
        revision = hmac.digest(_subscription_key(create=True), body, "sha256").hex()
        return {"revision": revision, "summary": summary,
                "state_fingerprint": _digest(_json_bytes([_subscription_replica_fingerprint(host, state),
                                                         selector["group"], selector["after"]]))}
    required = {"action"}
    if action == "route":
        required.add("route")
    elif action != "automatic":
        required.add("name")
    if action == "upsert":
        required.add("url")
    supplied = set(args) - {"revision"}
    optional = {"route"} if action in {"upsert", "delete"} else set()
    if action == "upsert":
        optional.add("automatic")
    _require(required <= supplied <= required | optional, "Invalid Mihomo subscription arguments")
    _require(type(args.get("automatic", False)) is bool, "Invalid automatic failover setting")
    request_auto = args.get("automatic", False) or action == "automatic"
    _require(not request_auto or host.managed or host.subscription_select_group,
             "Automatic failover requires an addon-managed NX-VPN group")
    if action == "automatic":
        _require(entries, "Add a VPN subscription before enabling failover")
    if action not in {"route", "automatic"}:
        _require(isinstance(name, str) and NAME_PATTERN.fullmatch(name), "Invalid Mihomo subscription name")
    if action == "upsert":
        _subscription_url(args["url"])
        _require(not request_auto or name not in entries, "A VPN exit with this name already exists")
        _require(name in entries or len(entries) < SUBSCRIPTION_LIMIT, "Too many Mihomo subscriptions")
    if action in {"delete", "refresh"}:
        _require(name in entries, "Unknown Mihomo subscription")
    count = len(entries) + int(action == "upsert" and name not in entries) - int(action == "delete")
    route = args.get("route", state["route"] if count else "direct")
    _require(route in ("direct", "vpn") and (route == "direct" or count),
             "Mihomo VPN routing requires a subscription")
    automatic = request_auto or "failover_order" in state
    if host.subscription_select_group and state.get("dedicated_group") and not automatic:
        selected = installation["selections"][host.subscription_select_group]
        removes_selection = ((route == "direct" and selected != SUBSCRIPTION_FALLBACK) or
                             (action == "delete" and selected.startswith(f"[NX {name}] ")))
        _require(not removes_selection, "Return the NX-VPN selection to PROXY before removing its active exit")
    summary = {"name": name, "action": action, "route": route,
               "group": host.subscription_select_group or _subscription_group({"route": route}),
               "subscription_count": count}
    if automatic:
        order = list(state.get("failover_order", sorted(entries)))
        if action == "upsert" and name not in entries:
            order.append(name)
        if action == "delete":
            order.remove(name)
        summary.update(automatic=True, failover_order=order)
    body = _json_bytes({"state": state, "summary": summary, "url": args.get("url"),
                        "target": _target_revision(host), "installation": installation})
    revision = hmac.digest(_subscription_key(create=True), body, "sha256").hex()
    return {"revision": revision, "summary": summary, "state_fingerprint": _subscription_replica_fingerprint(host, state)}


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


def _subscription_exits(state, *, strict, controller=None):
    try:
        raw = _controller_request(controller or _managed_controller(), "GET", "/providers/proxies")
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
        controller = _managed_controller()
        path = f"/proxies/{SUBSCRIPTION_GROUP}"
        group = _controller_request(controller, "GET", path)
        expected_type = "Fallback" if "failover_order" in state else "Selector"
        if expected_type == "Fallback" and group.get("fixed"):
            _clear_automatic_selection(controller, {SUBSCRIPTION_GROUP: group}, [SUBSCRIPTION_GROUP])
            group = _controller_request(controller, "GET", path)
        selected = group.get("now")
        _require(group.get("type") == expected_type and not group.get("fixed") and group.get("emptyFallback") == "REJECT"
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


def _adopted_config_snapshot(digest):
    _require(isinstance(digest, str) and DIGEST_PATTERN.fullmatch(digest), "Invalid Mihomo configuration snapshot")
    return STATE_DIR / f"subscription-config-{digest}.data"


def _adopted_save_config(raw):
    digest = _digest(raw)
    path = _adopted_config_snapshot(digest)
    if path.exists() or path.is_symlink():
        _require(_read(path, private=True)[0] == raw, "Mihomo configuration snapshot has changed")
    else:
        _write(path, raw)
    return digest


def _adopted_activate(host, transaction, state, version, *, selections):
    config = transaction["configuration"]
    raw = _read(_adopted_config_snapshot(config[version]), private=True)[0]
    _require(_digest(raw) == config[version], "Invalid Mihomo configuration backup")
    _adopted_layout(host, raw, state, state)
    _adopted_sources(host, state)
    _write(host.config, raw, config["mode"], (config["uid"], config["gid"]))
    _set_subscription_file(STATE_DIR / "subscriptions.json",
                           _json_bytes(state) if state["subscriptions"] or state.get("dedicated_group") else None,
                           mode=0o600)
    _adopted_reload(host, state, selections)


def _check_subscription_rollback(host, transaction, *, allow_restored):
    _require((host.managed or host.supports_subscriptions()) and _subscription_target(host) == transaction["target"],
             "Mihomo subscription rollback refused after target drift")
    before, after = transaction["before"], transaction["after"]
    accepted = (before, after) if allow_restored else (after,)
    _require(host.subscription_state in accepted, "Mihomo subscription rollback refused after state drift")
    if host.managed:
        _validate_managed_installation(_owned_manifest())
        _check_subscription_files(after, alternative=before if allow_restored else None)
    else:
        _adopted_live_config(host)
        if "selector" in transaction:
            _require(_digest(_read(host.config)[0]) == transaction["config"], "Mihomo selector configuration has changed")
            selected = transaction["selector"]
            _, current = _adopted_selector(host, selected["group"])
            options = {selected["after"]}
            if allow_restored:
                options.add(selected["before"])
            _require(current["now"] in options and selected["before"] in current["all"],
                     "Mihomo selector rollback refused after a selector change")
            return
        config = transaction["configuration"]
        accepted_configs = {config["after"]}
        if allow_restored:
            accepted_configs.add(config["before"])
        current, info = _read(host.config)
        _require(_digest(current) in accepted_configs and config["mode"] == stat.S_IMODE(info.st_mode)
                 and (info.st_uid, info.st_gid) == (config["uid"], config["gid"]),
                 "Mihomo subscription rollback refused after configuration drift")
        if not allow_restored:
            expected = transaction["selections"]
            if host.subscription_select_group:
                expected = _expected_adopted_selections(after, expected)
            _require(_adopted_selections(host, after) == expected,
                     "Mihomo subscription rollback refused after a selector change")


def _restore_subscriptions(host, transaction):
    _check_subscription_rollback(host, transaction, allow_restored=True)
    for entry in transaction["before"]["subscriptions"].values():
        _read_subscription_payload(entry)
    if host.managed:
        _activate_subscriptions(transaction["before"])
    elif "selector" in transaction:
        selected = transaction["selector"]
        _change_adopted_selector(host, selected["group"], selected["before"])
    else:
        _adopted_activate(host, transaction, transaction["before"], "before", selections=transaction["selections"])


def _subscription_target(host):
    revision = _target_revision(host).encode("ascii")
    if host.subscription_groups:
        revision += _json_bytes(host.subscription_groups)
    if host.subscription_select_group:
        revision += _json_bytes({"dedicated_group": host.subscription_select_group})
    return hmac.digest(_subscription_key(), revision, "sha256").hex()


def _commit_subscription(host, transaction, activate, revision, fingerprint):
    _store_transaction(transaction, begin=True)
    try:
        activate()
    except (ValueError, OSError) as error:
        try:
            _restore_subscriptions(_Host(host.policy), transaction)
            _finish_transaction(transaction, "rolled_back")
        except (ValueError, OSError) as rollback_error:
            raise MihomoRecoveryError("Mihomo subscription apply failed; automatic rollback needs recovery",
                                      transaction["token"]) from rollback_error
        raise ValueError("Mihomo subscription apply failed; previous profile restored") from error
    _finish_transaction(transaction, "applied")
    return {"token": transaction["token"], "revision": revision, "changed": True, "state_fingerprint": fingerprint}


def _apply_subscription_selection(host, args, preview):
    state = host.subscription_state
    selector, _ = _adopted_selection(host, state, args)
    fingerprint = preview["state_fingerprint"]
    config = _digest(_read(host.config)[0])
    _require(_plan_subscription(_Host(host.policy), args)["revision"] == preview["revision"],
             "Mihomo subscription preview is stale")
    if selector["before"] == selector["after"]:
        return {"token": "", "revision": preview["revision"], "changed": False, "state_fingerprint": fingerprint}
    transaction = {"kind": "subscription", "status": "pending", "token": secrets.token_hex(16),
                   "target": _subscription_target(host), "before": state, "after": state,
                   "selector": selector, "config": config}
    return _commit_subscription(host, transaction, lambda: _change_adopted_selector(
        host, selector["group"], selector["after"]), preview["revision"], fingerprint)


def _apply_subscription(host, args):
    preview = _plan_subscription(host, args)
    _require(isinstance(args["revision"], str) and DIGEST_PATTERN.fullmatch(args["revision"])
             and hmac.compare_digest(args["revision"], preview["revision"]), "Mihomo subscription preview is stale")
    if args["action"] in {"select", "fallback"}:
        return _apply_subscription_selection(host, args, preview)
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
    if preview["summary"].get("automatic") and (entries or host.subscription_select_group):
        after["failover_order"] = preview["summary"]["failover_order"]
    if host.subscription_select_group and (entries or before.get("dedicated_group")):
        after["dedicated_group"] = host.subscription_select_group
    if before == after:
        return {"token": "", "revision": preview["revision"], "changed": False,
                "state_fingerprint": _subscription_replica_fingerprint(host, after)}
    transaction = {"kind": "subscription", "status": "pending", "token": secrets.token_hex(16),
                   "target": _subscription_target(host), "before": before, "after": after}
    if host.managed:
        _validate_subscription_candidate(after)
    else:
        original, info = _read(host.config)
        patched = _adopted_candidate(host, original, before, after)
        _adopted_sources(host, after)
        with tempfile.TemporaryDirectory(prefix="validate-adopted-", dir=STATE_DIR) as directory:
            candidate = Path(directory) / "config.yaml"
            _write(candidate, patched)
            _validate_config(host.binary, candidate, host.home)
        transaction["configuration"] = {
            "before": _adopted_save_config(original), "after": _adopted_save_config(patched),
            "mode": stat.S_IMODE(info.st_mode), "uid": info.st_uid, "gid": info.st_gid,
        }
        transaction["selections"] = _adopted_selections(host)
    _require(_plan_subscription(_Host(host.policy), args)["revision"] == preview["revision"],
             "Mihomo subscription preview is stale")
    active = _systemctl("is-active", "mihomo.service", check=False)
    _require(active.stdout.strip() == b"active", "Mihomo service is not running")

    def activate():
        if host.managed:
            _activate_subscriptions(after)
        else:
            _adopted_activate(host, transaction, after, "after", selections=transaction["selections"])

    return _commit_subscription(host, transaction, activate, preview["revision"],
                                _subscription_replica_fingerprint(host, after))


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
            raise MihomoRecoveryError("Mihomo installation failed; automatic rollback needs recovery",
                                      transaction["token"]) from rollback_error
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
            elif transaction["kind"] == "provider":
                _restore_created_provider(_Host(policy), transaction)
            elif transaction["kind"] == "fallback_members":
                _restore_fallback(_Host(policy), transaction)
            elif transaction["kind"] == "peer_exit":
                _peer_routes().restore(_Host(policy), transaction)
            else:
                _restore_install(transaction, pending=True)
            _finish_transaction(transaction, "rolled_back")
        else:
            _finish_transaction(transaction, transaction["status"])
    except (ValueError, OSError, MihomoRecoveryError) as error:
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
    elif transaction["kind"] == "provider":
        _check_created_provider_rollback(host, transaction, pending=False)
    elif transaction["kind"] == "fallback_members":
        _check_fallback_rollback(host, transaction, pending=False)
    elif transaction["kind"] == "peer_exit":
        _peer_routes().check_rollback(host, transaction, pending=False)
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
        elif transaction["kind"] == "provider":
            _restore_created_provider(host, transaction)
        elif transaction["kind"] == "fallback_members":
            _restore_fallback(host, transaction)
        elif transaction["kind"] == "peer_exit":
            _peer_routes().restore(host, transaction)
        else:
            _restore_install(transaction)
        _finish_transaction(transaction, "rolled_back")
    except (ValueError, OSError) as error:
        raise MihomoRecoveryError("Mihomo rollback needs recovery", transaction["token"]) from error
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


def handle(op, args, policy, *, wg_policy=None, peer_routes_write=False):
    """Apply a fixed operation to the local host and return JSON-safe metadata."""
    _require(isinstance(op, str) and op in OPERATIONS, "Unsupported Mihomo operation")
    _require(isinstance(args, dict), "Invalid Mihomo arguments")
    required = set(OPERATIONS[op])
    optional = set()
    if op.startswith("mihomo.subscription."):
        optional = {"name", "url", "route", "group", "exit", "automatic"}
    elif op.startswith("mihomo.provider."):
        optional = {"domain", "domain_type", "fake_ip"}
    _require(required <= set(args) <= required | optional, "Invalid Mihomo arguments")
    try:
        if op == "mihomo.inventory":
            host = _Host(policy)
            result = _inventory(host)
            if wg_policy is not None:
                try:
                    view = _peer_routes().inventory(host, wg_policy)
                    if not peer_routes_write:
                        for peer in view["peers"]:
                            peer["editable"] = False
                    result["peer_routes"] = view
                except (ValueError, OSError):
                    result["peer_routes"] = {"supported": False, "exits": [], "peers": []}
            return result
        if op == "mihomo.rules.preview":
            return _plan_rules(_Host(policy), args)[0]
        if op == "mihomo.domain.preview":
            return _plan_rules(_Host(policy), args, append_domain=True)[0]
        if op == "mihomo.provider.preview":
            return _plan_created_provider(_Host(policy), args)[0]
        if op == "mihomo.fallback.preview":
            return _plan_fallback(_Host(policy), args)[0]
        if op == "mihomo.peer_exit.preview":
            _require(wg_policy is not None and peer_routes_write, "Host policy permits read-only routing")
            return _peer_routes().preview(_Host(policy), wg_policy, args)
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
            if op == "mihomo.domain.apply":
                return _apply_rules(host, args, append_domain=True)
            if op == "mihomo.provider.apply":
                return _apply_created_provider(host, args)
            if op == "mihomo.fallback.apply":
                return _apply_fallback(host, args)
            if op == "mihomo.peer_exit.apply":
                _require(wg_policy is not None and peer_routes_write, "Host policy permits read-only routing")
                return _peer_routes().apply(host, wg_policy, args)
            if op == "mihomo.install.apply":
                return _apply_install(host, args)
            if op == "mihomo.subscription.apply":
                return _apply_subscription(host, args)
            return _rollback(host, args)
    except (OSError, UnicodeError, json.JSONDecodeError, RecursionError) as error:
        raise ValueError("Mihomo host state is unavailable or invalid") from error
