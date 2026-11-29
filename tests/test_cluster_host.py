import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from host import agent, cluster, cluster_wg


SCOPE = {
    "interface": "wg-nxlab",
    "vip": "172.27.137.250",
    "address": "172.27.137.11",
    "peer_address": "172.27.137.12",
}
TOKEN = "f" * 32


class ClusterHostTest(unittest.TestCase):
    def test_attach_only_projects_vip_inside_configured_address_block(self):
        raw = b"""
        vrrp_instance LAN {
            unicast_peer { 172.27.137.250 }
            virtual_ipaddress {
                # 172.27.137.250/32
                172.27.137.251/32 dev eth0
            }
        }
        """
        self.assertFalse(cluster.configured_vip(raw, SCOPE["vip"]))
        self.assertTrue(cluster.configured_vip(raw.replace(b".251/", b".250/"), SCOPE["vip"]))

    def test_lan_checks_interface_scope_without_changing_links(self):
        pair = cluster.Pair.parse(SCOPE)
        links = [{"ifname": "enp0s1", "flags": ["UP"], "link_type": "ether", "addr_info": [
            {"family": "inet", "local": pair.address, "prefixlen": 24},
        ]}, {"ifname": pair.interface, "addr_info": [
            {"family": "inet", "local": "10.80.0.1", "prefixlen": 24},
            {"family": "inet6", "local": "fe80::1", "prefixlen": 64},
        ]}]
        output = lambda value: SimpleNamespace(stdout=json.dumps(value))
        with patch.object(cluster, "run", side_effect=[output(links), output([{"dev": "enp0s1"}])]):
            self.assertEqual(cluster.address_facts(pair), ("enp0s1", False, ["10.80.0.1/24"], True))
        with patch.object(cluster, "run", side_effect=[
            output(links), output([{"dev": "enp0s1", "gateway": "172.27.137.1"}]),
        ]), self.assertRaises(cluster.ClusterError):
            cluster.address_facts(pair)
        with self.assertRaises(cluster.ClusterError):
            cluster.Pair.parse({**SCOPE, "vip": SCOPE["peer_address"]})

    def test_stages_only_after_duplicate_address_probe(self):
        args = {**SCOPE, "primary": False, "vrid": 40, "token": TOKEN, "revision": "fresh"}
        observed = {
            "revision": args["revision"], "supports_create": True, "vip_iface": "eth0",
            "wg_public_key": "public", "wg_listen_port": 51820, "wg_peers_digest": "peers",
            "wg_addresses": ["10.80.0.1/24"],
        }
        with TemporaryDirectory() as directory:
            base = Path(directory)
            with patch.object(cluster, "STATE", base / "state.json"), patch.object(
                cluster, "MANAGED_CONFIG", base / "keepalived.conf"
            ), patch.object(cluster, "UNIT_FILE", base / cluster.MANAGED_UNIT), patch.object(
                cluster, "inspect", return_value=observed
            ), patch.object(cluster, "run", return_value=SimpleNamespace(returncode=1)):
                with self.assertRaisesRegex(cluster.ClusterError, "already in use"):
                    cluster.apply(args, True)
                self.assertEqual(list(base.iterdir()), [])
                with patch.object(cluster, "run", return_value=SimpleNamespace(returncode=0)) as command:
                    self.assertEqual(cluster.apply(args, True), {"token": TOKEN})
                    self.assertEqual(command.call_count, 2)
                    self.assertEqual({path.name for path in base.iterdir()}, {
                        "state.json", "keepalived.conf", cluster.MANAGED_UNIT,
                    })
                    config = (base / "keepalived.conf").read_text()
                    self.assertIn("priority 100", config)
                    self.assertIn("172.27.137.250/32 dev eth0", config)
                    self.assertIn("track_interface", config)

    def test_managed_vip_writes_require_explicit_root_policy(self):
        for operation in ("cluster.activate", "cluster.rollback", "cluster.wg.prepare"):
            with self.assertRaisesRegex(ValueError, "does not permit"):
                agent.execute(operation, {"token": TOKEN}, {"writes_enabled": True})

    def test_standby_profile_rejects_hooks_and_extraneous_routes(self):
        profile = (
            b"[Interface]\nAddress = 10.80.0.1/24\nListenPort = 51820\n"
            b"PrivateKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\n"
        )
        with self.assertRaisesRegex(cluster.ClusterError, "outside the clone scope"):
            cluster_wg.parse_profile(profile + b"PostUp = arbitrary\n")
        with patch.object(cluster_wg.wireguard, "_run", return_value="AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM="):
            with self.assertRaisesRegex(cluster.ClusterError, "outside the tunnel"):
                cluster_wg.parse_profile(profile + (
                    b"[Peer]\nPublicKey = AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=\nAllowedIPs = 0.0.0.0/0\n"
                ))
            parsed = cluster_wg.parse_profile(profile)
            self.assertEqual(parsed["addresses"], ["10.80.0.1/24"])
            self.assertNotIn(b"AQEBA", json.dumps(parsed).encode())


if __name__ == "__main__":
    unittest.main()
