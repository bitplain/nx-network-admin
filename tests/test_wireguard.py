import base64
import json
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch

from host import wireguard


def key(value):
    return base64.b64encode(bytes([value]) * 32).decode()


SERVER = key(1)
PRIVATE = key(2)
EXISTING = key(3)
NEW = key(4)
RUNTIME_ONLY = key(5)
PSK = key(6)
NEW_SERVER = key(7)
NEW_PRIVATE = key(8)
ORIGINAL = (
    f"[Interface]\nAddress = 10.41.0.1/24, fd41::1/64\nListenPort = 51820\n"
    f"PrivateKey = {PRIVATE}\nPostUp = /usr/bin/true\n\n"
    f"# peer: existing\n[Peer]\nPublicKey = {EXISTING}\n"
    f"PresharedKey = {PSK}\nAllowedIPs = 10.41.0.2/32, fd41::2/128\n"
).encode()
POLICY = {"interfaces": ["wg0"], "cluster_vip": "192.0.2.9", "allow_new_interfaces": True}


class Kernel:
    def __init__(self, config_dir):
        self.config_dir = config_dir
        self.peers = {"wg0": {EXISTING: ["10.41.0.2/32", "fd41::2/128"]}}
        self.links = {
            "wg0": ["10.41.0.1/24", "fd41::1/64"],
            "lan0": ["192.0.2.9/24"],
        }
        self.ports = {"wg0": 51820}
        self.public = {"wg0": SERVER}
        self.enabled = set()
        self.fail_peer_set = False
        self.partial_peer_set = False
        self.fail_peer_remove = False
        self.fail_start = False
        self.partial_start = False
        self.commands = []
        self.occupied_port = None
        self.peer_options = {EXISTING: {"PresharedKey": PSK, "Endpoint": "192.0.2.42:51820", "PersistentKeepalive": "25"}}

    def __call__(self, *args, input_data=None):
        self.commands.append(args)
        if args == ("ip", "-j", "address", "show"):
            return json.dumps([
                {"ifname": iface, "addr_info": [
                    {"family": "inet6" if ":" in addr else "inet",
                     "local": addr.split("/")[0], "prefixlen": int(addr.split("/")[1])}
                    for addr in addresses
                ]}
                for iface, addresses in self.links.items()
            ])
        if args == ("ip", "-j", "route", "show", "table", "all") or args == (
            "ip", "-j", "-6", "route", "show", "table", "all"
        ):
            return "[]"
        if args[:3] == ("wg", "show", "all"):
            field = args[3]
            if field in {"public-key", "listen-port"}:
                values = self.public if field == "public-key" else self.ports
                return "\n".join(f"{iface}\t{value}" for iface, value in values.items())
            rows = []
            for iface, peers in self.peers.items():
                for public_key, allowed_ips in peers.items():
                    values = {
                        "allowed-ips": " ".join(allowed_ips) or "(none)",
                        "transfer": "23\t42",
                        "latest-handshakes": "1000",
                    }
                    rows.append(f"{iface}\t{public_key}\t{values[field]}")
            return "\n".join(rows)
        if args[:2] == ("wg", "set"):
            _, _, iface, peer_word, public_key, action, *remaining = args
            assert peer_word == "peer"
            if action == "remove":
                self.peers[iface].pop(public_key, None)
                self.peer_options.pop(public_key, None)
                if self.fail_peer_remove:
                    raise ValueError("WireGuard remove failed after applying")
            else:
                assert action == "allowed-ips"
                self.peers[iface][public_key] = remaining[0].split(",")
                if self.fail_peer_set:
                    if self.partial_peer_set:
                        self.peers[iface][public_key] = self.peers[iface][public_key][:1]
                    raise ValueError("WireGuard command failed")
            return ""
        if args[:2] == ("wg", "showconf"):
            return f"[Interface]\nPrivateKey = {PRIVATE}\n" + "".join(
                f"\n[Peer]\nPublicKey = {public_key}\nAllowedIPs = {', '.join(allowed)}\n"
                + "".join(f"{k} = {v}\n" for k, v in self.peer_options.get(public_key, {}).items())
                for public_key, allowed in self.peers[args[2]].items()
            )
        if args[:2] == ("wg", "addconf"):
            self.assert_restore_input(input_data)
            fields = dict(line.split(" = ", 1) for line in input_data.splitlines()[1:])
            public_key = fields.pop("PublicKey")
            self.peers[args[2]][public_key] = fields.pop("AllowedIPs").split(", ")
            self.peer_options[public_key] = fields
            return ""
        if args == ("wg", "genkey"):
            return NEW_PRIVATE
        if args == ("wg", "pubkey") and input_data == NEW_PRIVATE + "\n":
            return NEW_SERVER
        if args[:5] == ("ss", "-H", "-u", "-a", "-n"):
            return "UNCONN" if args[5] == f"sport = :{self.occupied_port}" else ""
        if args[:2] == ("systemctl", "show"):
            iface = args[-1].removeprefix("wg-quick@").removesuffix(".service")
            active = "active" if iface in self.peers else "inactive"
            enabled = "enabled" if iface in self.enabled else "disabled"
            return (
                f"LoadState=loaded\nActiveState={active}\nUnitFileState={enabled}\n"
                "FragmentPath=/usr/lib/systemd/system/wg-quick@.service\nDropInPaths=\n"
            )
        if args[0] == "systemctl":
            iface = args[-1].removeprefix("wg-quick@").removesuffix(".service")
            action = args[1]
            if action == "enable":
                self.enabled.add(iface)
            elif action == "start":
                config = dict(
                    line.split(" = ", 1)
                    for line in (self.config_dir / f"{iface}.conf").read_text().splitlines()
                    if " = " in line
                )
                self.links[iface] = config["Address"].split(", ")
                if self.partial_start:
                    self.links[iface] = self.links[iface][:1]
                self.ports[iface] = int(config["ListenPort"])
                self.public[iface] = NEW_SERVER
                self.peers[iface] = {}
                if self.fail_start:
                    raise ValueError("systemd command failed")
            elif action == "stop":
                for value in (self.links, self.ports, self.public, self.peers):
                    value.pop(iface, None)
            elif action == "disable":
                self.enabled.discard(iface)
            else:
                raise AssertionError(args)
            return ""
        raise AssertionError(args)

    @staticmethod
    def assert_restore_input(data):
        assert data.startswith("[Peer]\n")
        assert data.count("[Peer]") == 1
        assert "[Interface]" not in data and "PrivateKey" not in data


class WireGuardTests(unittest.TestCase):
    def setUp(self):
        temp = self.enterContext(tempfile.TemporaryDirectory())
        self.config_dir = Path(temp) / "wireguard"
        self.config_dir.mkdir()
        self.config = self.config_dir / "wg0.conf"
        self.config.write_bytes(ORIGINAL)
        self.config.chmod(0o600)
        self.state_dir = Path(temp) / "state"
        self.kernel = Kernel(self.config_dir)
        self.enterContext(patch.object(wireguard, "CONFIG_DIR", self.config_dir))
        self.enterContext(patch.object(wireguard, "STATE_DIR", self.state_dir))
        self.enterContext(patch.object(wireguard, "_require_root"))
        self.enterContext(patch.object(wireguard, "_run", self.kernel))

    def request(self, op, args=None):
        return wireguard.handle(op, args or {}, POLICY)

    def peer_args(self):
        return {"interface": "wg0", "name": "new-client", "public_key": NEW,
                "allowed_ips": ["10.41.0.14/32", "fd41::14/128"]}

    def interface_args(self):
        return {"interface": "wg-nxlab", "addresses": ["10.52.0.1/24", "fd52::1/64"], "port": 51844}

    def apply(self, prefix, args):
        preview = self.request(prefix + ".preview", args)
        return self.request(prefix + ".apply", {**args, "revision": preview["revision"]})

    def test_inventory_merges_config_and_kernel_without_secrets(self):
        self.kernel.peers["wg0"][RUNTIME_ONLY] = ["fd41::99/128"]
        inventory = self.request("wg.inventory")
        self.assertTrue(inventory["vip_owner"])
        interface, = inventory["interfaces"]
        self.assertEqual(interface["public_key"], SERVER)
        peers = {row["public_key"]: row for row in interface["peers"]}
        self.assertEqual(peers[EXISTING], {
            "name": "existing", "public_key": EXISTING, "configured": True, "runtime": True,
            "allowed_ips": ["10.41.0.2/32", "fd41::2/128"], "handshake": 1000, "rx": 23, "tx": 42,
        })
        self.assertFalse(peers[RUNTIME_ONLY]["configured"])
        self.assertNotIn(PSK, json.dumps(inventory))
        self.assertNotIn(PRIVATE, json.dumps(inventory))

    def test_inventory_accepts_legacy_config_without_explicit_prefixes(self):
        self.config.write_bytes(ORIGINAL.replace(b"10.41.0.2/32, fd41::2/128", b"10.41.0.2, fd41::2"))
        existing, = self.request("wg.inventory")["interfaces"][0]["peers"]
        self.assertEqual(existing["allowed_ips"], ["10.41.0.2/32", "fd41::2/128"])

    def test_inventory_redacts_malformed_configuration(self):
        self.config.write_bytes(ORIGINAL.replace(b"51820", PRIVATE.encode()))
        with self.assertRaises(ValueError) as failure:
            self.request("wg.inventory")
        self.assertNotIn(PRIVATE, str(failure.exception))

    def test_peer_apply_and_rollback_preserve_original_config_and_live_peer(self):
        result = self.apply("wg.peer", self.peer_args())
        self.assertEqual(self.kernel.peers["wg0"][NEW], ["10.41.0.14/32", "fd41::14/128"])
        self.assertEqual(self.kernel.peers["wg0"][EXISTING], ["10.41.0.2/32", "fd41::2/128"])
        self.assertTrue(self.config.read_bytes().startswith(ORIGINAL))
        token = result["token"]
        self.assertEqual(stat.S_IMODE(self.config.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE((self.state_dir / token).stat().st_mode), 0o700)
        self.assertTrue(self.request("wg.rollback", {"token": token})["rolled_back"])
        self.assertEqual(self.config.read_bytes(), ORIGINAL)
        self.assertNotIn(NEW, self.kernel.peers["wg0"])
        self.assertFalse(any(command[0] == "systemctl" for command in self.kernel.commands))

    def test_peer_rejects_configured_and_runtime_ipv6_overlap(self):
        for target in ("fd41::2/127", "fd41::98/127"):
            with self.subTest(target=target):
                self.kernel.peers["wg0"][RUNTIME_ONLY] = ["fd41::99/128"]
                args = {**self.peer_args(), "allowed_ips": [target]}
                with self.assertRaises(ValueError):
                    self.request("wg.peer.preview", args)
        self.assertEqual(self.config.read_bytes(), ORIGINAL)

    def test_peer_revision_detects_runtime_drift(self):
        args = self.peer_args()
        revision = self.request("wg.peer.preview", args)["revision"]
        self.kernel.peers["wg0"][RUNTIME_ONLY] = ["fd41::99/128"]
        with self.assertRaises(ValueError):
            self.request("wg.peer.apply", {**args, "revision": revision})
        self.assertNotIn(NEW, self.kernel.peers["wg0"])

    def test_peer_set_partial_failure_is_rolled_back(self):
        self.kernel.fail_peer_set = True
        with self.assertRaises(ValueError):
            self.apply("wg.peer", self.peer_args())
        self.assertEqual(self.config.read_bytes(), ORIGINAL)
        self.assertEqual(set(self.kernel.peers["wg0"]), {EXISTING})

    def test_incomplete_kernel_peer_addition_is_removed(self):
        self.kernel.fail_peer_set = True
        self.kernel.partial_peer_set = True
        with self.assertRaises(ValueError):
            self.apply("wg.peer", self.peer_args())
        self.assertEqual(self.config.read_bytes(), ORIGINAL)
        self.assertEqual(set(self.kernel.peers["wg0"]), {EXISTING})

    def test_peer_names_allow_labels_and_reject_config_injection(self):
        args = {**self.peer_args(), "name": "Роутер 2"}
        result = self.apply("wg.peer", args)
        self.assertEqual(result["summary"]["name"], "Роутер 2")
        inventory = self.request("wg.inventory")
        peer = next(peer for peer in inventory["interfaces"][0]["peers"] if peer["public_key"] == NEW)
        self.assertEqual(peer["name"], "Роутер 2")
        with self.assertRaises(ValueError):
            self.request("wg.peer.preview", {**args, "name": "peer\nPreUp = false"})

    def test_interface_creation_generates_key_and_can_be_rolled_back(self):
        args = self.interface_args()
        result = self.apply("wg.interface", args)
        config = self.config_dir / "wg-nxlab.conf"
        self.assertEqual(result["public_key"], NEW_SERVER)
        self.assertNotIn(NEW_PRIVATE, json.dumps(result))
        self.assertIn("PrivateKey = " + NEW_PRIVATE, config.read_text())
        self.assertEqual(stat.S_IMODE(config.stat().st_mode), 0o600)
        self.assertIn("wg-nxlab", self.kernel.enabled)
        self.assertEqual(len(self.request("wg.inventory")["interfaces"]), 2)
        self.assertTrue(self.request("wg.rollback", {"token": result["token"]})["rolled_back"])
        self.assertFalse(config.exists())
        self.assertNotIn("wg-nxlab", self.kernel.links)
        self.assertNotIn("wg-nxlab", self.kernel.enabled)

    def test_interface_rejects_an_occupied_udp_port_and_an_overlapping_subnet(self):
        self.kernel.occupied_port = 51844
        args = self.interface_args()
        with self.assertRaises(ValueError):
            self.request("wg.interface.preview", args)
        self.kernel.occupied_port = None
        with self.assertRaises(ValueError):
            self.request("wg.interface.preview", {**args, "addresses": ["192.0.2.1/25"]})

    def test_interface_start_partial_failure_removes_configs_runtime_and_boot_enable(self):
        self.kernel.fail_start = True
        with self.assertRaises(ValueError):
            self.apply("wg.interface", self.interface_args())
        self.assertFalse((self.config_dir / "wg-nxlab.conf").exists())
        self.assertNotIn("wg-nxlab", self.kernel.links)
        self.assertNotIn("wg-nxlab", self.kernel.enabled)

    def test_interface_partial_addresses_can_be_cleaned_up_on_start_failure(self):
        self.kernel.fail_start = True
        self.kernel.partial_start = True
        with self.assertRaises(ValueError):
            self.apply("wg.interface", self.interface_args())
        self.assertFalse((self.config_dir / "wg-nxlab.conf").exists())
        self.assertNotIn("wg-nxlab", self.kernel.links)
        self.assertNotIn("wg-nxlab", self.kernel.enabled)

    def test_rollback_refuses_config_changed_after_apply(self):
        result = self.apply("wg.peer", self.peer_args())
        current = self.config.read_bytes() + b"\n# manual change\n"
        self.config.write_bytes(current)
        with self.assertRaises(ValueError):
            self.request("wg.rollback", {"token": result["token"]})
        self.assertEqual(self.config.read_bytes(), current)
        self.assertIn(NEW, self.kernel.peers["wg0"])

    def test_revoke_is_targeted_and_rollback_restores_private_peer_options(self):
        other = (f"\n# Do not reformat unrelated config\n# peer: second\n[Peer]\nPublicKey = {NEW}\n"
                 "AllowedIPs = 10.41.0.14/32\n").encode()
        self.config.write_bytes(ORIGINAL + other)
        self.kernel.peers["wg0"][NEW] = ["10.41.0.14/32"]
        original_options = dict(self.kernel.peer_options[EXISTING])
        result = self.apply("wg.revoke", {"interface": "wg0", "public_key": EXISTING})
        self.assertTrue(result["summary"]["present"])
        self.assertNotIn(PSK, json.dumps(result))
        self.assertNotIn(EXISTING.encode(), self.config.read_bytes())
        self.assertNotIn(b"# peer: existing", self.config.read_bytes())
        self.assertTrue(self.config.read_bytes().endswith(other))
        self.assertEqual(self.kernel.peers["wg0"], {NEW: ["10.41.0.14/32"]})
        backup = self.state_dir / result["token"] / "before-peer.conf"
        self.assertEqual(stat.S_IMODE(backup.stat().st_mode), 0o600)
        self.assertTrue(self.request("wg.rollback", {"token": result["token"]})["rolled_back"])
        self.assertEqual(self.config.read_bytes(), ORIGINAL + other)
        self.assertEqual(self.kernel.peer_options[EXISTING], original_options)
        self.assertEqual(self.kernel.peers["wg0"][NEW], ["10.41.0.14/32"])
        self.assertFalse(any(command[0] == "systemctl" for command in self.kernel.commands))

    def test_revoke_absence_is_a_no_op_with_a_revision(self):
        args = {"interface": "wg0", "public_key": NEW}
        result = self.apply("wg.revoke", args)
        self.assertFalse(result["summary"]["present"])
        self.assertNotIn("token", result)
        self.assertFalse(self.state_dir.exists())
        self.assertEqual(self.config.read_bytes(), ORIGINAL)
        preview = self.request("wg.revoke.preview", args)
        self.apply("wg.peer", self.peer_args())
        with self.assertRaisesRegex(ValueError, "stale"):
            self.request("wg.revoke.apply", {**args, "revision": preview["revision"]})
        self.assertIn(NEW, self.kernel.peers["wg0"])

    def test_revoke_detects_key_options_drift_but_accepts_roaming(self):
        args = {"interface": "wg0", "public_key": EXISTING}
        preview = self.request("wg.revoke.preview", args)
        self.kernel.peer_options[EXISTING]["PersistentKeepalive"] = "10"
        with self.assertRaisesRegex(ValueError, "stale"):
            self.request("wg.revoke.apply", {**args, "revision": preview["revision"]})
        preview = self.request("wg.revoke.preview", args)
        self.kernel.peer_options[EXISTING]["Endpoint"] = "192.0.2.43:51820"
        result = self.request("wg.revoke.apply", {**args, "revision": preview["revision"]})
        self.request("wg.rollback", {"token": result["token"]})
        self.assertEqual(self.kernel.peer_options[EXISTING]["Endpoint"], "192.0.2.43:51820")

    def test_revoke_command_failure_restores_persisted_and_live_peer(self):
        self.kernel.fail_peer_remove = True
        args = {"interface": "wg0", "public_key": EXISTING}
        with self.assertRaisesRegex(ValueError, "was rolled back"):
            self.apply("wg.revoke", args)
        self.assertEqual(self.config.read_bytes(), ORIGINAL)
        self.assertIn(EXISTING, self.kernel.peers["wg0"])
        self.assertEqual(self.kernel.peer_options[EXISTING]["PresharedKey"], PSK)


if __name__ == "__main__":
    unittest.main()
