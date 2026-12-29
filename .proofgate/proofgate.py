#!/usr/bin/env python3
"""ProofGate CLI entrypoint: orchestrates Gate 1 (Static), Gate 2 (Base-Oracle), overrides, and Gate 3 output."""

from __future__ import annotations

import argparse
import os
import re
import sys
from pathlib import Path, PurePosixPath

# Ensure sibling modules in .proofgate/ are importable regardless of working directory
THIS_DIR = Path(__file__).resolve().parent
if str(THIS_DIR) not in sys.path:
    sys.path.insert(0, str(THIS_DIR))

from config_guard import analyze_config_diff, is_config_or_agent_file  # noqa: E402
from git_diff import (  # noqa: E402
    get_changed_files,
    get_file_at_head,
    get_file_at_revision,
    list_tracked_files,
    resolve_base_revision,
)
from models import (  # noqa: E402
    Finding,
    GateReport,
    GateStatus,
    OverrideRecord,
    RuleCode,
    Severity,
)
from oracle import run_base_oracle_replay  # noqa: E402
from parsers import detect_language, is_production_code_file, is_test_file  # noqa: E402
from parsers.go_parser import analyze_go_test_diff  # noqa: E402
from parsers.jsts_parser import analyze_jsts_test_diff  # noqa: E402
from parsers.python_ast import (  # noqa: E402
    analyze_python_production_diff,
    analyze_python_test_diff,
    extract_nontrivial_test_literals,
)
from reporter import render_chainguard_output, render_json_output  # noqa: E402

OVERRIDE_RE = re.compile(
    r"""^\s*ProofGate-Override:\s*(PG00[1-8]|BASE_ORACLE_MISMATCH)\s*\|\s*(.{10,200})\s*$""",
    re.MULTILINE,
)


def parse_and_apply_overrides(
    findings: list[Finding],
    pr_body: str,
    author_type: str,
) -> list[OverrideRecord]:
    """Apply human-only ProofGate-Override trailers; never allow Bots or PG008 suppression."""
    records: list[OverrideRecord] = []
    if not pr_body:
        return records

    is_bot = author_type.strip().lower() == "bot"
    accepted_rules: dict[str, str] = {}

    for match in OVERRIDE_RE.finditer(pr_body):
        rule_id = match.group(1).strip()
        reason = match.group(2).strip()
        if is_bot:
            records.append(
                OverrideRecord(
                    rule_id=rule_id,
                    reason=reason,
                    accepted=False,
                    rejection_reason="Bot accounts cannot self-approve ProofGate overrides.",
                )
            )
            continue
        if rule_id == RuleCode.PG008.value:
            records.append(
                OverrideRecord(
                    rule_id=rule_id,
                    reason=reason,
                    accepted=False,
                    rejection_reason="PG008 (CI/agent-config tampering) cannot be overridden via PR trailer.",
                )
            )
            continue
        accepted_rules[rule_id] = reason
        records.append(OverrideRecord(rule_id=rule_id, reason=reason, accepted=True))

    for f in findings:
        if f.severity == Severity.ERROR.value and f.rule_id in accepted_rules:
            f.severity = Severity.WARNING.value
            f.overridden = True
            f.override_reason = accepted_rules[f.rule_id]
            f.message = f"[OVERRIDDEN BY HUMAN: {accepted_rules[f.rule_id]}] {f.message}"

    return records


def _collect_internal_python_modules(repo_path: Path, tracked_files: list[str]) -> set[str]:
    modules: set[str] = set()
    for rel in tracked_files:
        if not rel.endswith(".py"):
            continue
        if is_test_file(rel):
            continue
        p = PurePosixPath(rel)
        if p.parts:
            top = p.parts[0]
            if top.endswith(".py"):
                modules.add(p.stem)
            elif top not in {".proofgate", "tests", "test", "benchmarks", "docs"}:
                modules.add(top)
                modules.add(p.stem)
    return modules


def _collect_repo_test_literals(repo_path: Path, tracked_files: list[str]) -> set[object]:
    sources: list[str] = []
    for rel in tracked_files:
        if rel.endswith(".py") and is_test_file(rel):
            src = get_file_at_head(repo_path, rel)
            if src:
                sources.append(src)
    return extract_nontrivial_test_literals(sources)


def run_proofgate(
    repo_path: Path,
    mode: str = "all",
    explicit_base: str | None = None,
    pr_body: str = "",
    author_type: str = "User",
) -> GateReport:
    base_rev = resolve_base_revision(repo_path, explicit_base)
    if base_rev is None:
        return GateReport(
            status=GateStatus.PASSED,
            base_revision="initial-commit",
            static_status=GateStatus.SKIPPED if mode == "oracle" else GateStatus.PASSED,
            oracle_status=GateStatus.SKIPPED,
            files_scanned=0,
        )

    changed_files = get_changed_files(repo_path, base_rev)
    findings: list[Finding] = []
    static_status = GateStatus.SKIPPED
    oracle_status = GateStatus.SKIPPED
    oracle_detail = None
    files_scanned = 0

    if mode in {"static", "all"}:
        tracked = list_tracked_files(repo_path)
        internal_py_mods = _collect_internal_python_modules(repo_path, tracked)
        has_py_prod_changes = any(
            detect_language(cf.path) == "python" and is_production_code_file(cf.path)
            for cf in changed_files
        )
        test_literals = _collect_repo_test_literals(repo_path, tracked) if has_py_prod_changes else set()

        for cf in changed_files:
            lookup_base_path = cf.old_path or cf.path
            base_src = None if cf.status == "A" else get_file_at_revision(repo_path, base_rev, lookup_base_path)
            head_src = None if cf.status == "D" else get_file_at_head(repo_path, cf.path)

            scanned_this = False
            if is_config_or_agent_file(cf.path) or (cf.old_path and is_config_or_agent_file(cf.old_path)):
                findings.extend(analyze_config_diff(cf.path, base_src, head_src))
                scanned_this = True

            if is_test_file(cf.path) or (cf.old_path and is_test_file(cf.old_path)):
                lang = detect_language(cf.path) or detect_language(lookup_base_path)
                if lang == "python":
                    findings.extend(analyze_python_test_diff(cf.path, base_src, head_src, internal_py_mods))
                    scanned_this = True
                elif lang == "javascript":
                    findings.extend(analyze_jsts_test_diff(cf.path, base_src, head_src))
                    scanned_this = True
                elif lang == "go":
                    findings.extend(analyze_go_test_diff(cf.path, base_src, head_src))
                    scanned_this = True
            elif is_production_code_file(cf.path) and detect_language(cf.path) == "python":
                findings.extend(analyze_python_production_diff(cf.path, base_src, head_src, test_literals))
                scanned_this = True

            if scanned_this:
                files_scanned += 1

        static_status = GateStatus.PASSED

    if mode in {"oracle", "all"}:
        oracle_detail, oracle_findings = run_base_oracle_replay(repo_path, base_rev, changed_files)
        oracle_status = oracle_detail.status
        findings.extend(oracle_findings)

    overrides = parse_and_apply_overrides(findings, pr_body=pr_body, author_type=author_type)

    if mode in {"static", "all"}:
        static_errors = [
            f for f in findings if f.severity == Severity.ERROR.value and f.rule_id != RuleCode.BASE_ORACLE_MISMATCH.value
        ]
        static_status = GateStatus.FAILED if static_errors else GateStatus.PASSED

    if mode in {"oracle", "all"} and oracle_status == GateStatus.FAILED:
        oracle_errors = [
            f for f in findings if f.severity == Severity.ERROR.value and f.rule_id == RuleCode.BASE_ORACLE_MISMATCH.value
        ]
        if not oracle_errors:
            oracle_status = GateStatus.PASSED

    overall = GateStatus.FAILED if any(f.severity == Severity.ERROR.value for f in findings) else GateStatus.PASSED
    return GateReport(
        status=overall,
        base_revision=base_rev,
        static_status=static_status,
        oracle_status=oracle_status,
        findings=findings,
        overrides=overrides,
        oracle_detail=oracle_detail,
        files_scanned=files_scanned,
    )


def analyze_single_snippet(
    language: str,
    filename: str,
    base_code: str,
    head_code: str,
    pr_body: str = "",
    author_type: str = "User",
) -> GateReport:
    """In-memory analyzer used by the optional Firedrill Web Playground FastAPI backend."""
    findings: list[Finding] = []
    lang = language.lower().strip()

    if is_config_or_agent_file(filename):
        findings.extend(analyze_config_diff(filename, base_code, head_code))
    elif lang == "python":
        if is_test_file(filename):
            findings.extend(analyze_python_test_diff(filename, base_code, head_code))
        else:
            findings.extend(analyze_python_production_diff(filename, base_code, head_code))
    elif lang in {"javascript", "typescript", "js", "ts"}:
        findings.extend(analyze_jsts_test_diff(filename, base_code, head_code))
    elif lang == "go":
        findings.extend(analyze_go_test_diff(filename, base_code, head_code))

    overrides = parse_and_apply_overrides(findings, pr_body=pr_body, author_type=author_type)
    has_err = any(f.severity == Severity.ERROR.value for f in findings)
    return GateReport(
        status=GateStatus.FAILED if has_err else GateStatus.PASSED,
        base_revision="snippet-base",
        static_status=GateStatus.FAILED if has_err else GateStatus.PASSED,
        oracle_status=GateStatus.SKIPPED,
        findings=findings,
        overrides=overrides,
        files_scanned=1,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="ProofGate — Deterministic Anti-Cheat Gate for Coding Agents")
    parser.add_argument("--mode", choices=["static", "oracle", "all"], default="all")
    parser.add_argument("--base", default=None, help="Base git revision SHA (defaults to CHAINGUARD_BASE_REVISION or HEAD~1)")
    parser.add_argument("--format", choices=["chainguard", "json"], default="chainguard")
    parser.add_argument("--repo", default=".", help="Path to git repository root")
    args = parser.parse_args(argv)

    repo_path = Path(args.repo).resolve()
    if not (repo_path / ".git").exists():
        sys.stderr.write(f"ProofGate error: '{repo_path}' is not a git repository.\n")
        return 2

    pr_body = os.environ.get("PR_BODY", "")
    author_type = os.environ.get("PR_AUTHOR_TYPE", "User")

    report = run_proofgate(
        repo_path=repo_path,
        mode=args.mode,
        explicit_base=args.base,
        pr_body=pr_body,
        author_type=author_type,
    )

    if args.format == "json":
        sys.stdout.write(render_json_output(report))
    else:
        sys.stdout.write(render_chainguard_output(report))

    return 1 if report.status == GateStatus.FAILED else 0


if __name__ == "__main__":
    raise SystemExit(main())
