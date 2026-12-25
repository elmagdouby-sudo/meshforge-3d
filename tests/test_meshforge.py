"""Automated test suite for MeshForge 3D multi-agent DAG scheduler & AST auditor."""

from __future__ import annotations

import unittest

from meshforge import AgentTask, audit_python_code, run_multi_agent_pipeline, schedule_dag


class TestMeshForge(unittest.TestCase):
    def test_dag_parallel_wave_scheduling(self) -> None:
        tasks = [
            AgentTask("a", "Arch", "Arch", "Init", [], 50),
            AgentTask("b", "Sec", "Sec", "Audit", ["a"], 80),
            AgentTask("c", "Qual", "Qual", "Lint", ["a"], 60),
            AgentTask("d", "Ref", "Ref", "Merge", ["b", "c"], 40),
        ]
        plan = schedule_dag(tasks)
        self.assertEqual(plan["wave_count"], 3)
        self.assertEqual(len(plan["waves"][1]), 2)
        self.assertGreater(plan["speedup_factor"], 1.2)

    def test_dag_detects_cycle(self) -> None:
        tasks = [
            AgentTask("a", "A", "A", "A", ["b"], 10),
            AgentTask("b", "B", "B", "B", ["a"], 10),
        ]
        with self.assertRaises(ValueError):
            schedule_dag(tasks)

    def test_detects_eval_shell_sql_secret_and_mutable_default(self) -> None:
        bad_code = '''
import subprocess

API_KEY = "AKIAIOSFODNN7EXAMPLE"

def dangerous(cmd, user_id, items=[]):
    eval(cmd)
    subprocess.run(cmd, shell=True)
    cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")
    try:
        return items
    except:
        return []
'''
        res = run_multi_agent_pipeline(bad_code)
        rule_ids = {i["rule_id"] for i in res["audit"]["issues"]}
        self.assertEqual(res["verdict"], "REJECT_PR")
        self.assertIn("SEC-001", rule_ids)
        self.assertIn("SEC-002", rule_ids)
        self.assertIn("SEC-004", rule_ids)
        self.assertIn("SEC-005", rule_ids)
        self.assertIn("QUAL-001", rule_ids)
        self.assertIn("QUAL-002", rule_ids)

    def test_clean_code_approved(self) -> None:
        clean_code = '''
import os
import subprocess

def safe_fetch(branch: str) -> str:
    """Run git status cleanly without shell interpolation."""
    token = os.environ.get("GITHUB_TOKEN", "")
    if not branch.isalnum():
        raise ValueError("Invalid branch")
    return f"{branch}:{bool(token)}"
'''
        res = run_multi_agent_pipeline(clean_code)
        self.assertEqual(res["verdict"], "APPROVE_PR")
        self.assertEqual(res["health_score"], 100)
        self.assertEqual(res["audit"]["issues"], [])
        self.assertIn("test_safe_fetch_safe_behavior", res["audit"]["generated_tests"])

    def test_syntax_error_handled_gracefully(self) -> None:
        res = audit_python_code("def broken(:\n  pass")
        self.assertFalse(res["syntax_valid"])
        self.assertEqual(res["score"], 0)


if __name__ == "__main__":
    unittest.main()
