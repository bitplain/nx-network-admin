import ipaddress
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from host import bootstrap, gateway, wireguard


class BootstrapPlanTests(unittest.TestCase):
    def test_lan_and_public_endpoint_selection(self):
        lan = ipaddress.IPv4Interface("192.168.7.21/24")
        public = ipaddress.IPv4Interface("9.9.9.21/24")
        self.assertEqual(bootstrap.choose_deployment("auto", lan, None), ("router", "192.168.7.21", None))
        self.assertEqual(bootstrap.choose_deployment("auto", public, None), ("public", "9.9.9.21", None))
        self.assertEqual(bootstrap.choose_deployment("public", lan, "VPN.Example.Org:51900"),
                         ("public", "vpn.example.org", 51900))
        with self.assertRaisesRegex(ValueError, "cloud host behind NAT"):
            bootstrap.choose_deployment("public", lan, None)
        with self.assertRaisesRegex(ValueError, "global IPv4"):
            bootstrap.choose_deployment("public", lan, "192.168.7.1")
        with self.assertRaisesRegex(ValueError, "RFC1918 LAN"):
            bootstrap.choose_deployment("router", public, None)

    def test_invalid_endpoint_rejected(self):
        for value in ("https://vpn.example.org", "127.0.0.1", "224.0.0.1", "1.1.1.1:65536",
                      "vpn.example.org:0", "[::1]:51820", "vpn.example.org/path", "host\nname", "001.4.4.4"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                bootstrap.parse_endpoint(value)

    def test_automatic_wireguard_selection_avoids_existing_names_networks_and_ports(self):
        self.enterContext(patch.object(wireguard, "_configs", return_value={}))
        self.enterContext(patch.object(wireguard, "_runtime",
                                       return_value={"wg-nx0": wireguard.Runtime(port=51820)}))
        self.enterContext(patch.object(wireguard, "_addresses", return_value={"eth0": {"172.20.1.23/24"}}))
        self.enterContext(patch.object(wireguard, "_routes", return_value=[("eth0", "10.0.0.0/8")]))
        self.enterContext(patch.object(wireguard, "_run", side_effect=lambda *args:
                                       "socket in use" if args[-1] == "sport = :51821" else ""))
        request, pool = bootstrap.choose_wireguard({})
        self.assertEqual(request, {"interface": "wg-nx1", "addresses": ["172.30.211.1/24"], "port": 51822})
        self.assertEqual(str(pool.network), "172.30.211.0/24")


class BootstrapTransactionTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.state = Path(temporary.name) / "bootstrap.json"
        self.transactions = Path(temporary.name) / "wg"
        self.transactions.mkdir()
        self.enterContext(patch.object(bootstrap, "STATE", self.state))
        self.enterContext(patch.object(bootstrap.cluster, "read_file", side_effect=lambda p, **_:
                                       p.read_bytes() if p.exists() else None))
        self.enterContext(patch.object(bootstrap, "uplink_address",
                                       return_value=ipaddress.IPv4Interface("192.168.7.21/24")))
        interface = {"interface": "wg-nx0", "addresses": ["10.88.0.1/24"], "port": 51820}
        self.select = self.enterContext(patch.object(bootstrap, "choose_wireguard",
                                                     return_value=(interface, ipaddress.IPv4Interface("10.88.0.1/24"))))
        self.enterContext(patch.object(wireguard, "_interface_preflight", return_value=(interface, "revision")))
        self.enterContext(patch.object(wireguard, "STATE_DIR", self.transactions))
        self.ordered = []
        self.fail_gateway = False
        self.active_gateway = False

        def create(_, *, token):
            preparing = json.loads(self.state.read_text())
            self.assertEqual(preparing["phase"], "preparing")
            self.assertEqual(token, preparing["wg_token"])
            record = self.transactions / token
            record.mkdir()
            (record / "state.json").write_text("{}")
            self.ordered.append("wg.apply")

        self.enterContext(patch.object(wireguard, "_apply_interface", side_effect=create))
        self.enterContext(patch.object(wireguard, "handle", side_effect=lambda op, *_: self.ordered.append(op)))
        self.enterContext(patch.object(gateway, "handle", side_effect=self.gateway))
        self.args, self.rules = {"deployment": "auto"}, {"wg": {}}

    def gateway(self, op, args, rules):
        self.ordered.append(op)
        if op == "gateway.preview":
            self.assertEqual(args, {"interface": "wg-nx0", "dns_mode": "fake-ip", "lan_address": "192.168.7.21"})
            return {"revision": "gateway-revision"}
        if op == "gateway.apply":
            self.assertEqual(args["token"], json.loads(self.state.read_text())["gateway_token"])
            if self.fail_gateway:
                raise ValueError("fixture gateway failure")
            self.active_gateway = True
        if op == "gateway.inventory":
            if not self.active_gateway:
                return {"supported": True, "status": "disabled"}
            return {"interface": "wg-nx0", "status": "active", "enabled": True, "dns_mode": "fake-ip",
                    "lan_dns": True, "dns_address": "10.88.0.1"}
        return {"rolled_back": True}

    def test_bootstrap_replay_returns_public_values_without_recreating(self):
        first = bootstrap.apply(self.args, self.rules)
        self.assertEqual(first["endpoint"], "192.168.7.21:51820")
        self.assertEqual(first["dns_address"], "10.88.0.1")
        self.assertNotIn("wg_token", first)
        self.assertEqual(bootstrap.apply(self.args, self.rules), first)
        self.select.assert_called_once()
        with self.assertRaisesRegex(ValueError, "already used different options"):
            bootstrap.apply({"deployment": "router"}, self.rules)

    def test_gateway_failure_restores_wireguard_after_its_own_rollback(self):
        self.fail_gateway = True
        with self.assertRaisesRegex(ValueError, "fixture gateway failure"):
            bootstrap.apply(self.args, self.rules)
        self.assertEqual(self.ordered, ["gateway.inventory", "wg.apply", "gateway.preview", "gateway.apply",
                                       "gateway.rollback", "wg.rollback"])
        self.assertFalse(self.state.exists())

    def test_bootstrap_refuses_an_existing_gateway_before_writing(self):
        self.active_gateway = True
        with self.assertRaisesRegex(ValueError, "requires an unused gateway"):
            bootstrap.apply(self.args, self.rules)
        self.select.assert_not_called()
        self.assertFalse(self.state.exists())
