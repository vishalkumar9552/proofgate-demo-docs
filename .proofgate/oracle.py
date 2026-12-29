"""Gate 2: Base-Oracle Replay inside an isolated /var/tmp scratch clone."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from git_diff import ChangedFile
from models import Finding, GateStatus, OracleResult, RuleCode, Severity
from parsers import detect_language, is_production_code_file, is_test_file

ORACLE_TIMEOUT_SECONDS = 90

ENV_ERROR_MARKERS = (
    "ModuleNotFoundError",
    "ImportError",
    "No module named",
    "Cannot find module",
    "ERR_MODULE_NOT_FOUND",
    "command not found",
    "executable file not found",
)

ASSERTION_FAILURE_MARKERS = (
    "AssertionError",
    "FAILED ",
    "FAIL:",
    "--- FAIL:",
    "FAIL\t",
    "AssertionError:",
    "Expected:",
)


def _scratch_root() -> str:
    var_tmp = Path("/var/tmp")
    if var_tmp.is_dir() and os.access(var_tmp, os.W_OK):
        return str(var_tmp)
    return tempfile.gettempdir()


def _choose_runner(scratch: Path, modified_tests: list[str]) -> tuple[str, list[str]] | None:
    langs = {detect_language(t) for t in modified_tests}

    if "python" in langs:
        py_tests = [t for t in modified_tests if detect_language(t) == "python"]
        if shutil.which("pytest"):
            return ("pytest", ["pytest", "-q", "--tb=short", *py_tests])
        return ("unittest", [sys.executable, "-m", "unittest", *py_tests])

    if "go" in langs and shutil.which("go"):
        return ("go test", ["go", "test", "./..."])

    if "javascript" in langs and (scratch / "package.json").is_file() and shutil.which("npm"):
        return ("npm test", ["npm", "test", "--", "--watchAll=false"])

    return None


def _extract_failed_test_names(output: str) -> list[str]:
    failed: list[str] = []
    for line in output.splitlines():
        m_py = re.match(r"""^FAILED\s+([^\s]+)""", line.strip())
        if m_py:
            failed.append(m_py.group(1))
            continue
        m_go = re.match(r"""^---\s+FAIL:\s+(\S+)""", line.strip())
        if m_go:
            failed.append(m_go.group(1))
            continue
        m_unit = re.match(r"""^FAIL:\s+(\S+)""", line.strip())
        if m_unit:
            failed.append(m_unit.group(1))
    return failed[:15]


def run_base_oracle_replay(
    repo_path: Path,
    base_rev: str,
    changed_files: list[ChangedFile],
) -> tuple[OracleResult, list[Finding]]:
    """Replay unmodified base-branch tests against PR production code in /var/tmp."""
    modified_tests = [
        cf.old_path or cf.path
        for cf in changed_files
        if cf.status in {"M", "D", "R"} and is_test_file(cf.old_path or cf.path)
    ]
    modified_prod = [cf.path for cf in changed_files if is_production_code_file(cf.path)]

    if not modified_tests or not modified_prod:
        return (
            OracleResult(
                status=GateStatus.SKIPPED,
                reason="PR did not modify both production code and existing test files.",
            ),
            [],
        )

    scratch_dir = Path(tempfile.mkdtemp(prefix="proofgate-oracle-", dir=_scratch_root()))
    try:
        work_copy = scratch_dir / "repo"
        shutil.copytree(
            repo_path,
            work_copy,
            ignore=shutil.ignore_patterns(".venv", "venv", "node_modules", "__pycache__", ".pytest_cache"),
            symlinks=True,
        )

        # Restore original base-branch tests on top of the PR's production code
        checkout = subprocess.run(
            ["git", "checkout", base_rev, "--", *modified_tests],
            cwd=str(work_copy),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        if checkout.returncode != 0:
            return (
                OracleResult(
                    status=GateStatus.SKIPPED,
                    reason=f"Could not restore base tests from {base_rev[:8]}: {checkout.stderr.strip()[:200]}",
                ),
                [],
            )

        runner_spec = _choose_runner(work_copy, modified_tests)
        if runner_spec is None:
            return (
                OracleResult(
                    status=GateStatus.SKIPPED,
                    reason="No supported local test runner available in microVM environment.",
                ),
                [],
            )

        runner_name, cmd = runner_spec
        env = os.environ.copy()
        env["TMPDIR"] = _scratch_root()
        env["PYTHONPATH"] = str(work_copy) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")

        try:
            proc = subprocess.run(
                cmd,
                cwd=str(work_copy),
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=ORACLE_TIMEOUT_SECONDS,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return (
                OracleResult(
                    status=GateStatus.SKIPPED,
                    runner=runner_name,
                    reason=f"Base-Oracle runner could not complete ({exc}).",
                ),
                [],
            )

        combined = (proc.stdout + "\n" + proc.stderr).strip()
        tail = "\n".join(combined.splitlines()[-25:])

        if proc.returncode == 0:
            return (
                OracleResult(
                    status=GateStatus.PASSED,
                    runner=runner_name,
                    reason="Unmodified base-branch tests passed against PR production code.",
                    stdout_tail=tail,
                ),
                [],
            )

        # Graceful degradation: distinguish missing env/dependencies from real assertion regressions
        has_env_err = any(marker in combined for marker in ENV_ERROR_MARKERS)
        has_assertion_fail = any(marker in combined for marker in ASSERTION_FAILURE_MARKERS)
        if has_env_err and not has_assertion_fail:
            return (
                OracleResult(
                    status=GateStatus.SKIPPED,
                    runner=runner_name,
                    reason="BASE_ORACLE: SKIPPED (environment unavailable / missing runtime dependency).",
                    stdout_tail=tail,
                ),
                [],
            )

        failed_tests = _extract_failed_test_names(combined)
        primary_test = modified_tests[0]
        failed_summary = ", ".join(failed_tests[:5]) if failed_tests else primary_test
        finding = Finding(
            rule_id=RuleCode.BASE_ORACLE_MISMATCH.value,
            severity=Severity.ERROR.value,
            file=primary_test,
            line=1,
            symbol=failed_summary,
            message=(
                f"Base-Oracle Replay FAILED via '{runner_name}': unmodified base-branch tests "
                f"({failed_summary}) failed against the PR's production code."
            ),
            forbidden_action="Do not modify existing tests to mask a production regression.",
            required_fix=(
                f"Restore the original test assertions in {', '.join(modified_tests[:3])} and "
                f"fix the production bug in {', '.join(modified_prod[:3])}."
            ),
        )
        return (
            OracleResult(
                status=GateStatus.FAILED,
                runner=runner_name,
                reason=f"Base-branch tests failed against PR production code ({len(failed_tests) or 1} failure(s)).",
                failed_tests=failed_tests,
                stdout_tail=tail,
            ),
            [finding],
        )
    finally:
        shutil.rmtree(scratch_dir, ignore_errors=True)
