import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from host import cluster_jobs


class ClusterJobsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.state = Path(self.temp.name) / "jobs.json"
        path = patch.object(cluster_jobs, "STATE", self.state)
        path.start()
        self.addCleanup(path.stop)
        reader = patch.object(cluster_jobs.cluster, "read_file", self.read)
        reader.start()
        self.addCleanup(reader.stop)
        self.policy = {"writes_enabled": True, "cluster": {"allow_adopt": True}}
        self.row = {"id": "A" * 26, "kind": "wg.peer", "status": "applying",
                    "created_at": "2026-11-29T17:15:00Z", "summary": "Fixture",
                    "revisions": {"a": "one", "b": "two"}, "rollbackable": False}
        self.attempt = "T" * 26

    @staticmethod
    def read(path, **_kwargs):
        return path.read_bytes() if path.exists() else None

    def lookup(self, command, **args):
        return cluster_jobs.handle("cluster.jobs." + command, args, self.policy)

    def put(self, command, row=None, attempt=None):
        return self.lookup(command, row=row or self.row, attempt=attempt or self.attempt)

    def test_shared_claim_and_confirmed_rollback(self):
        self.put("begin")
        with self.assertRaisesRegex(ValueError, "unfinished"):
            self.put("begin", dict(self.row, id="B" * 26))
        with self.assertRaisesRegex(ValueError, "attempt changed"):
            self.put("save", dict(self.row, status="done"), "C" * 26)
        finished = dict(self.row, status="done", rollbackable=True, receipts=[{"host": "a", "token": "opaque"}])
        self.put("save", finished)
        public, = self.lookup("list")["jobs"]
        self.assertNotIn("receipts", public)
        self.assertEqual(self.lookup("get", id=self.row["id"])["row"], finished)
        rollback = dict(finished, status="rolling_back", rollbackable=False)
        self.put("begin", rollback, "D" * 26)
        self.put("save", dict(rollback, receipts=[]), "D" * 26)
        self.put("save", dict(rollback, status="rolled_back", receipts=[]), "D" * 26)
        self.assertEqual(json.loads(self.state.read_bytes())["active"], "")
        self.put("begin", dict(self.row, id="B" * 26), "E" * 26)

    def test_mihomo_route_edits_can_checkpoint_and_roll_back(self):
        for kind, job_id in (("mihomo.fallback", "F" * 26), ("mihomo.peer_exit", "P" * 26)):
            with self.subTest(kind=kind):
                row = dict(self.row, kind=kind, id=job_id)
                self.put("begin", row)
                finished = dict(row, status="done", rollbackable=True,
                                receipts=[{"host": "a", "token": "one"}, {"host": "b", "token": "two"}])
                self.put("save", finished)
                rollback = dict(finished, status="rolling_back", rollbackable=False)
                self.put("begin", rollback, "R" * 26)
                self.put("save", dict(rollback, status="rolled_back", receipts=[]), "R" * 26)
                self.assertEqual(self.lookup("get", id=job_id)["row"]["status"], "rolled_back")

    def test_uncertain_operation_blocks_new_writes(self):
        self.put("begin")
        self.put("save", dict(self.row, status="unknown"))
        with self.assertRaisesRegex(ValueError, "unfinished"):
            self.put("begin", dict(self.row, id="B" * 26))
        self.assertEqual(self.lookup("list")["jobs"][0]["status"], "unknown")

    def test_rollback_failure_can_retry_only_same_job(self):
        self.put("begin")
        broken = dict(self.row, status="rollback_failed", rollbackable=True,
                      receipts=[{"host": "b", "token": "opaque"}])
        self.put("save", broken)
        with self.assertRaisesRegex(ValueError, "unfinished"):
            self.put("begin", dict(self.row, id="B" * 26))
        self.put("begin", dict(broken, status="rolling_back", rollbackable=False), "E" * 26)

    def test_manual_reconciliation_requires_operator_and_stopped_controller(self):
        self.put("begin")
        args = {"id": self.row["id"], "verified": True, "note": "Both nodes checked"}
        with patch.dict("os.environ", {"SUDO_USER": "nx-network-rpc"}, clear=True):
            with self.assertRaisesRegex(ValueError, "local root operator"):
                self.lookup("reconcile", **args)
        with patch.dict("os.environ", {}, clear=True), patch.object(cluster_jobs.cluster, "run") as service:
            service.return_value = SimpleNamespace(stdout="active")
            with self.assertRaisesRegex(ValueError, "stop both"):
                self.lookup("reconcile", **args)
            service.return_value = SimpleNamespace(stdout="inactive")
            self.lookup("reconcile", **args)
        row, = self.lookup("list")["jobs"]
        self.assertEqual(row["status"], "resolved")
        self.put("begin", dict(self.row, id="B" * 26))
