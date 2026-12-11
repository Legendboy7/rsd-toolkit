from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from rsd.allowlist import Allowlist  # noqa: E402
from rsd.demo import demo_data  # noqa: E402
from rsd.detect import analyze  # noqa: E402
from rsd.models import Conn, Proc, Severity  # noqa: E402
from rsd.rules import RULES, RULES_BY_ID  # noqa: E402


def run_demo(allowlist: Allowlist | None = None):
    procs, conns = demo_data()
    return analyze(procs, conns, allowlist, platform="posix")


class DemoTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.findings = run_demo()
        cls.by_pid = {f.proc.pid: f for f in cls.findings}

    def test_expected_processes_are_flagged(self):
        self.assertEqual({4242, 4243, 7100, 8100, 9100}, set(self.by_pid))

    def test_web_reverse_shell_is_critical(self):
        f = self.by_pid[4242]
        self.assertEqual(Severity.CRITICAL, f.severity)
        self.assertIn("RS-001", f.rule_ids)
        self.assertIn("RS-002", f.rule_ids)

    def test_python_stager_is_critical(self):
        f = self.by_pid[4243]
        self.assertEqual(Severity.CRITICAL, f.severity)
        self.assertIn("RS-004", f.rule_ids)

    def test_phishing_chain_is_high(self):
        f = self.by_pid[7100]
        self.assertEqual(Severity.HIGH, f.severity)
        self.assertIn("RS-008", f.rule_ids)
        self.assertIn("RS-009", f.rule_ids)

    def test_bind_shell_is_high(self):
        f = self.by_pid[8100]
        self.assertIn("RS-006", f.rule_ids)

    def test_normal_ssh_session_is_not_flagged(self):
        self.assertNotIn(5001, self.by_pid)

    def test_local_dev_server_is_not_flagged(self):
        self.assertNotIn(6000, self.by_pid)

    def test_score_is_capped_at_100(self):
        self.assertLessEqual(self.by_pid[4242].score, 100)

    def test_findings_sorted_by_score(self):
        scores = [f.score for f in self.findings]
        self.assertEqual(sorted(scores, reverse=True), scores)

    def test_json_serializes(self):
        payload = json.dumps([f.to_dict() for f in self.findings])
        self.assertIn('"rules"', payload)


class AllowlistTests(unittest.TestCase):
    def test_rule_id_suppresses_one_signal(self):
        allow = Allowlist(rule_ids={"RS-005"})
        by_pid = {f.proc.pid: f for f in run_demo(allow)}
        self.assertNotIn("RS-005", by_pid[4242].rule_ids)
        self.assertIn("RS-001", by_pid[4242].rule_ids)

    def test_remote_cidr_suppresses_network_hit(self):
        import ipaddress

        allow = Allowlist(remote_cidrs=[ipaddress.ip_network("203.0.113.0/24")])
        by_pid = {f.proc.pid: f for f in run_demo(allow)}
        for f in by_pid.values():
            self.assertNotIn("RS-005", f.rule_ids)

    def test_process_name_suppresses_entire_process(self):
        allow = Allowlist(process_names={"python3"})
        pids = {f.proc.pid for f in run_demo(allow)}
        self.assertNotIn(4243, pids)

    def test_path_prefix_suppresses_process(self):
        allow = Allowlist(paths=[r"c:\windows\system32\windowspowershell"])
        pids = {f.proc.pid for f in run_demo(allow)}
        self.assertNotIn(7100, pids)

    def test_empty_allowlist_changes_nothing(self):
        self.assertEqual(len(run_demo(Allowlist())), len(run_demo()))

    def test_allowlist_tolerates_utf8_bom(self):
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "allow.json"
            path.write_text(
                '\ufeff{"process_names": ["nc"]}', encoding="utf-8"
            )
            allow = Allowlist.load(path)
        pids = {f.proc.pid for f in run_demo(allow)}
        self.assertNotIn(8100, pids)


class RuleTests(unittest.TestCase):
    def test_ids_are_unique_and_documented(self):
        ids = [r.id for r in RULES]
        self.assertEqual(len(ids), len(set(ids)))
        for rule in RULES:
            self.assertTrue(rule.description)
            self.assertTrue(rule.remediation)
            self.assertIn(rule.confidence, {"low", "medium", "high"})

    def test_lookup_table_matches_catalog(self):
        self.assertEqual({r.id for r in RULES}, set(RULES_BY_ID))

    def test_private_destination_does_not_trigger_egress(self):
        proc = Proc(1, 0, "bash", "/bin/bash", ("bash",), "root", tty="")
        conn = Conn(1, "10.0.0.5", 4444, "10.0.0.9", 4444, "ESTABLISHED")
        findings = analyze({1: proc}, [conn], platform="posix")
        self.assertFalse(any("RS-005" in f.rule_ids for f in findings))


class SeverityTests(unittest.TestCase):
    def test_thresholds(self):
        self.assertEqual(Severity.INFO, Severity.from_score(0))
        self.assertEqual(Severity.LOW, Severity.from_score(15))
        self.assertEqual(Severity.MEDIUM, Severity.from_score(30))
        self.assertEqual(Severity.HIGH, Severity.from_score(50))
        self.assertEqual(Severity.CRITICAL, Severity.from_score(75))


if __name__ == "__main__":
    unittest.main(verbosity=2)
