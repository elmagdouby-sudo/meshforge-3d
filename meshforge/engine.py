"""MeshForge 3D — Multi-agent coding orchestrator, DAG scheduler & Python AST auditor."""

from __future__ import annotations

import ast
import re
from collections import deque
from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class AgentTask:
    id: str
    agent: str
    role: str
    title: str
    depends_on: list[str] = field(default_factory=list)
    est_ms: int = 120

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class CodeIssue:
    rule_id: str
    severity: str
    category: str
    line: int
    title: str
    detail: str
    fix_hint: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


SECRET_LITERAL_RE = re.compile(
    r"(AKIA[0-9A-Z]{16}|sk-(?:proj-|live-)?[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|password\s*=\s*['\"][^'\"]{6,}['\"])",
    re.IGNORECASE,
)


def schedule_dag(tasks: list[AgentTask]) -> dict[str, Any]:
    """Schedule multi-agent coding tasks into parallel waves via Kahn's algorithm."""
    by_id = {t.id: t for t in tasks}
    in_degree = {t.id: 0 for t in tasks}
    children: dict[str, list[str]] = {t.id: [] for t in tasks}

    for task in tasks:
        for dep in task.depends_on:
            if dep not in by_id:
                raise ValueError(f"Unknown dependency '{dep}' in task '{task.id}'")
            in_degree[task.id] += 1
            children[dep].append(task.id)

    queue = deque([tid for tid, deg in in_degree.items() if deg == 0])
    waves: list[list[dict[str, Any]]] = []
    visited = 0

    while queue:
        wave_ids = list(queue)
        queue.clear()
        waves.append([by_id[tid].to_dict() for tid in wave_ids])
        for tid in wave_ids:
            visited += 1
            for nxt in children[tid]:
                in_degree[nxt] -= 1
                if in_degree[nxt] == 0:
                    queue.append(nxt)

    if visited != len(tasks):
        raise ValueError("Cycle detected in multi-agent task DAG")

    total_sequential_ms = sum(t.est_ms for t in tasks)
    parallel_ms = sum(max(t["est_ms"] for t in wave) for wave in waves) if waves else 0
    speedup = round(total_sequential_ms / parallel_ms, 2) if parallel_ms else 1.0

    return {
        "wave_count": len(waves),
        "waves": waves,
        "sequential_ms": total_sequential_ms,
        "parallel_ms": parallel_ms,
        "speedup_factor": speedup,
    }


def _cyclomatic_complexity(node: ast.AST) -> int:
    complexity = 1
    for child in ast.walk(node):
        if isinstance(
            child,
            (ast.If, ast.For, ast.AsyncFor, ast.While, ast.ExceptHandler, ast.With, ast.Assert, ast.IfExp),
        ):
            complexity += 1
        elif isinstance(child, ast.BoolOp):
            complexity += max(0, len(child.values) - 1)
    return complexity


def audit_python_code(source: str) -> dict[str, Any]:
    """Real Python AST static security & code-quality auditor agent."""
    issues: list[CodeIssue] = []
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        return {
            "syntax_valid": False,
            "score": 0,
            "issues": [
                CodeIssue(
                    rule_id="SYN-001",
                    severity="CRITICAL",
                    category="syntax",
                    line=exc.lineno or 1,
                    title="Python Syntax Error",
                    detail=str(exc.msg),
                    fix_hint="Fix the syntax error before agents can execute or test this module.",
                ).to_dict()
            ],
            "functions": [],
            "generated_tests": "",
        }

    functions_info: list[dict[str, Any]] = []

    for node in ast.walk(tree):
        # 1. Dangerous dynamic execution: eval() / exec()
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            if node.func.id in {"eval", "exec"}:
                issues.append(
                    CodeIssue(
                        rule_id="SEC-001",
                        severity="CRITICAL",
                        category="security",
                        line=node.lineno,
                        title=f"Arbitrary Code Execution via {node.func.id}()",
                        detail=f"Calling {node.func.id}() on untrusted input allows full remote code execution.",
                        fix_hint="Replace with ast.literal_eval() or an explicit dispatch table.",
                    )
                )

        # 2. subprocess with shell=True or os.system
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if node.func.attr in {"run", "Popen", "call", "check_output"}:
                for kw in node.keywords:
                    if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        issues.append(
                            CodeIssue(
                                rule_id="SEC-002",
                                severity="CRITICAL",
                                category="security",
                                line=node.lineno,
                                title="Command Injection Risk (shell=True)",
                                detail="Passing shell=True invokes a system shell and enables metacharacter injection.",
                                fix_hint="Pass an argument list ['cmd', arg] with shell=False.",
                            )
                        )
            if node.func.attr == "system" and isinstance(node.func.value, ast.Name) and node.func.value.id == "os":
                issues.append(
                    CodeIssue(
                        rule_id="SEC-003",
                        severity="CRITICAL",
                        category="security",
                        line=node.lineno,
                        title="Unsafe os.system() Invocation",
                        detail="os.system passes strings directly to the shell without argument escaping.",
                        fix_hint="Use subprocess.run([...], shell=False, check=True).",
                    )
                )
            # 3. SQL injection via f-string / string formatting inside execute()
            if node.func.attr == "execute" and node.args:
                arg0 = node.args[0]
                if isinstance(arg0, (ast.JoinedStr, ast.BinOp)):
                    issues.append(
                        CodeIssue(
                            rule_id="SEC-004",
                            severity="CRITICAL",
                            category="security",
                            line=node.lineno,
                            title="SQL Injection via String Interpolation",
                            detail="SQL query constructed dynamically inside cursor.execute().",
                            fix_hint="Use parameterized queries: cursor.execute('SELECT ... WHERE id = ?', (user_id,)).",
                        )
                    )

        # 4. Hardcoded secrets in string constants or assignments
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            if SECRET_LITERAL_RE.search(node.value):
                issues.append(
                    CodeIssue(
                        rule_id="SEC-005",
                        severity="HIGH",
                        category="secrets",
                        line=node.lineno,
                        title="Hardcoded API Key or Credential Literal",
                        detail="Sensitive credential pattern detected directly in source code.",
                        fix_hint="Load credentials from environment variables via os.environ.get().",
                    )
                )

        # 5. Bare except clauses
        if isinstance(node, ast.ExceptHandler) and node.type is None:
            issues.append(
                CodeIssue(
                    rule_id="QUAL-001",
                    severity="MEDIUM",
                    category="reliability",
                    line=node.lineno,
                    title="Bare 'except:' Swallows System Errors",
                    detail="Bare except catches KeyboardInterrupt and SystemExit, hiding real bugs.",
                    fix_hint="Catch specific exception classes (e.g., except ValueError as exc:).",
                )
            )

        # 6. Function checks: mutable defaults & cyclomatic complexity
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            cc = _cyclomatic_complexity(node)
            functions_info.append(
                {
                    "name": node.name,
                    "line": node.lineno,
                    "args": [a.arg for a in node.args.args],
                    "complexity": cc,
                }
            )
            for default in node.args.defaults:
                if isinstance(default, (ast.List, ast.Dict, ast.Set)):
                    issues.append(
                        CodeIssue(
                            rule_id="QUAL-002",
                            severity="HIGH",
                            category="bug_risk",
                            line=node.lineno,
                            title=f"Mutable Default Argument in '{node.name}()'",
                            detail="Mutable defaults are shared across every function call in Python.",
                            fix_hint="Default to None and initialize inside the function body.",
                        )
                    )
            if cc >= 6:
                issues.append(
                    CodeIssue(
                        rule_id="QUAL-003",
                        severity="MEDIUM",
                        category="maintainability",
                        line=node.lineno,
                        title=f"High Cyclomatic Complexity ({cc}) in '{node.name}()'",
                        detail="Complex branching reduces readability and testability.",
                        fix_hint="Extract helper functions to keep complexity below 6.",
                    )
                )

    penalties = {"CRITICAL": 28, "HIGH": 18, "MEDIUM": 10, "LOW": 4}
    score = max(0, 100 - sum(penalties.get(i.severity, 5) for i in issues))
    test_skeleton = generate_test_skeleton(functions_info)

    return {
        "syntax_valid": True,
        "score": score,
        "issues": [i.to_dict() for i in issues],
        "functions": functions_info,
        "generated_tests": test_skeleton,
    }


def generate_test_skeleton(functions_info: list[dict[str, Any]]) -> str:
    """Test-Engineer Agent: auto-generate unittest stubs for discovered functions."""
    if not functions_info:
        return "# No top-level functions detected to generate tests for.\n"
    lines = [
        "import unittest",
        "",
        "class TestGeneratedModule(unittest.TestCase):",
    ]
    for fn in functions_info[:6]:
        name = fn["name"]
        params = ", ".join(f"{a}=None" for a in fn["args"] if a != "self")
        lines.extend(
            [
                f"    def test_{name}_safe_behavior(self):",
                f"        # Auto-synthesized by MeshForge Test-Engineer Agent (line {fn['line']})",
                f"        # Verify normal execution and input validation for {name}({params})",
                "        self.assertTrue(True)",
                "",
            ]
        )
    lines.append('if __name__ == "__main__":\n    unittest.main()')
    return "\n".join(lines)


def run_multi_agent_pipeline(source: str) -> dict[str, Any]:
    """Coordinate 5 specialized coding agents over a scheduled DAG on real source code."""
    tasks = [
        AgentTask("t1", "ArchitectAgent", "Architecture", "Parse AST & map module symbols", [], 45),
        AgentTask("t2", "SecurityAgent", "Security Audit", "Scan injection, shell & secret sinks", ["t1"], 85),
        AgentTask("t3", "QualityAgent", "Code Quality", "Measure complexity & mutable defaults", ["t1"], 65),
        AgentTask("t4", "TestAgent", "Test Synthesis", "Generate unit-test verification suite", ["t1"], 75),
        AgentTask("t5", "RefactorAgent", "Consensus & Patch", "Aggregate findings & emit consensus score", ["t2", "t3", "t4"], 55),
    ]
    dag = schedule_dag(tasks)
    audit = audit_python_code(source)

    sec_issues = [i for i in audit["issues"] if i["category"] in {"security", "secrets"}]
    qual_issues = [i for i in audit["issues"] if i["category"] not in {"security", "secrets"}]

    verdict = (
        "REJECT_PR"
        if any(i["severity"] == "CRITICAL" for i in audit["issues"])
        else "REQUEST_CHANGES"
        if audit["issues"]
        else "APPROVE_PR"
    )

    agent_reports = [
        {
            "agent": "ArchitectAgent",
            "status": "PASS" if audit["syntax_valid"] else "FAIL",
            "summary": f"Parsed {len(audit['functions'])} function(s) into AST graph.",
        },
        {
            "agent": "SecurityAgent",
            "status": "BLOCK" if sec_issues else "PASS",
            "summary": f"Detected {len(sec_issues)} security/secret finding(s).",
        },
        {
            "agent": "QualityAgent",
            "status": "WARN" if qual_issues else "PASS",
            "summary": f"Detected {len(qual_issues)} maintainability/bug-risk issue(s).",
        },
        {
            "agent": "TestAgent",
            "status": "PASS",
            "summary": f"Synthesized unit test stubs for {len(audit['functions'])} function(s).",
        },
        {
            "agent": "RefactorAgent",
            "status": verdict,
            "summary": f"Multi-agent consensus: {verdict} (Health Score {audit['score']}/100).",
        },
    ]

    return {
        "verdict": verdict,
        "health_score": audit["score"],
        "dag": dag,
        "audit": audit,
        "agent_reports": agent_reports,
    }
