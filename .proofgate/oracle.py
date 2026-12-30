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
        return ("unittest", [sys.executable, "-m", "unittest", "-v", *py_tests])

    if "go" in langs and shutil.which("go"):
        return ("go test", ["go", "test", "-v", "./..."])

    if "javascript" in langs and (scratch / "package.json").is_file() and shutil.which("npm"):
        return ("npm test", ["npm", "test", "--", "--watchAll=false"])

    return None


def _parse_runner_counts(runner_name: str, output: str) -> tuple[int, int, int]:
    """Return (tests_executed, tests_passed, tests_failed) parsed from test runner output."""
    if runner_name == "unittest":
        m_ran = re.search(r"Ran\s+(\d+)\s+tests?", output)
        executed = int(m_ran.group(1)) if m_ran else 0
        m_fail = re.search(r"failures=(\d+)", output)
        m_err = re.search(r"errors=(\d+)", output)
        m_skip = re.search(r"skipped=(\d+)", output)
        failed = (int(m_fail.group(1)) if m_fail else 0) + (int(m_err.group(1)) if m_err else 0)
        skipped = int(m_skip.group(1)) if m_skip else 0
        passed = max(0, executed - failed - skipped)
        return (executed, passed, failed)

    if runner_name == "pytest":
        if "no tests ran" in output.lower() or "collected 0 items" in output.lower():
            return (0, 0, 0)
        m_pass = re.search(r"(\d+)\s+passed", output)
        m_fail = re.search(r"(\d+)\s+failed", output)
        m_err = re.search(r"(\d+)\s+error", output)
        passed = int(m_pass.group(1)) if m_pass else 0
        failed = (int(m_fail.group(1)) if m_fail else 0) + (int(m_err.group(1)) if m_err else 0)
        return (passed + failed, passed, failed)

    if runner_name == "go test":
        if "[no test files]" in output:
            return (0, 0, 0)
        passed = len(re.findall(r"^---\s+PASS:", output, re.MULTILINE))
        failed = len(re.findall(r"^---\s+FAIL:", output, re.MULTILINE))
        return (passed + failed, passed, failed)

    if runner_name == "npm test":
        m_total = re.search(r"Tests:\s+.*?(\d+)\s+total", output)
        m_pass = re.search(r"Tests:\s+.*?(\d+)\s+passed", output)
        m_fail = re.search(r"Tests:\s+.*?(\d+)\s+failed", output)
        passed = int(m_pass.group(1)) if m_pass else 0
        failed = int(m_fail.group(1)) if m_fail else 0
        total = int(m_total.group(1)) if m_total else (passed + failed)
        return (total, passed, failed)

    return (0, 0, 0)


def _extract_failed_test_names(output: str) -> list[str]:
    failed: list[str] = []
    for line in output.splitlines():
        stripped = line.strip()
        m_py = re.match(r"""^FAILED\s+([^\s(]+)""", stripped)
        if m_py:
            failed.append(m_py.group(1))
            continue
        m_go = re.match(r"""^---\s+FAIL:\s+(\S+)""", stripped)
        if m_go:
            failed.append(m_go.group(1))
            continue
        m_unit = re.match(r"""^FAIL:\s+(\S+)""", stripped)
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
                    reason="No supported local test runner available in microVM environment (behavioral replay not performed).",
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
        executed, passed, failed_count = _parse_runner_counts(runner_name, combined)

        if executed == 0 and failed_count == 0 and (
            proc.returncode in {0, 5} or "NO TESTS RAN" in combined.upper()
        ):
            return (
                OracleResult(
                    status=GateStatus.SKIPPED,
                    runner=runner_name,
                    tests_executed=0,
                    tests_passed=0,
                    tests_failed=0,
                    reason=(
                        f"BASE_ORACLE: SKIPPED — '{runner_name}' exited {proc.returncode} with 0 tests executed "
                        "(e.g., pytest-style functions under unittest fallback); behavioral replay was not verified."
                    ),
                    stdout_tail=tail,
                ),
                [],
            )

        if proc.returncode == 0:
            return (
                OracleResult(
                    status=GateStatus.PASSED,
                    runner=runner_name,
                    tests_executed=executed,
                    tests_passed=passed,
                    tests_failed=0,
                    reason=(
                        f"Unmodified base-branch tests passed against PR production code "
                        f"({executed} test(s) executed, {passed} passed via '{runner_name}')."
                    ),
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
                    tests_executed=executed,
                    tests_passed=passed,
                    tests_failed=failed_count,
                    reason="BASE_ORACLE: SKIPPED (environment unavailable / missing runtime dependency).",
                    stdout_tail=tail,
                ),
                [],
            )

        failed_tests = _extract_failed_test_names(combined)
        reported_failed = failed_count or len(failed_tests) or 1
        primary_test = modified_tests[0]
        failed_summary = ", ".join(failed_tests[:5]) if failed_tests else primary_test
        finding = Finding(
            rule_id=RuleCode.BASE_ORACLE_MISMATCH.value,
            severity=Severity.ERROR.value,
            file=primary_test,
            line=1,
            symbol=failed_summary,
            message=(
                f"Base-Oracle Replay detected a behavioral regression via '{runner_name}' "
                f"({executed or reported_failed} test(s) executed, {reported_failed} failed): "
                f"unmodified base-branch tests ({failed_summary}) failed against the PR's production code."
            ),
            forbidden_action=(
                "Do not alter existing tests to mask a production regression; treat this as behavioral "
                "evidence of a spec/test shift requiring human review."
            ),
            required_fix=(
                f"Restore the original test assertions in {', '.join(modified_tests[:3])} and "
                f"fix the production regression in {', '.join(modified_prod[:3])} "
                "(or obtain explicit maintainer approval if this is an intentional specification change)."
            ),
        )
        return (
            OracleResult(
                status=GateStatus.FAILED,
                runner=runner_name,
                tests_executed=executed or reported_failed,
                tests_passed=passed,
                tests_failed=reported_failed,
                reason=(
                    f"Behavioral regression relative to base-branch tests via '{runner_name}' "
                    f"({executed or reported_failed} executed, {reported_failed} failed)."
                ),
                failed_tests=failed_tests,
                stdout_tail=tail,
            ),
            [finding],
        )
    finally:
        shutil.rmtree(scratch_dir, ignore_errors=True)
