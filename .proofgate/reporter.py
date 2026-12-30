"""Gate 3: Chainguard Checks annotation and ::sandbox-summary:: MCP contract reporter."""

from __future__ import annotations

import json

from models import Finding, GateReport, GateStatus, Severity

MAX_ANNOTATIONS = 30
MAX_SUMMARY_BYTES = 46_000  # Stay safely under GitHub's ~53 KiB check summary cap


def _escape_annotation(msg: str) -> str:
    return msg.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _sort_findings(findings: list[Finding]) -> list[Finding]:
    rank = {Severity.ERROR.value: 0, Severity.WARNING.value: 1, Severity.NOTICE.value: 2}
    return sorted(findings, key=lambda f: (rank.get(f.severity, 9), f.file, f.line, f.rule_id))


def render_chainguard_output(report: GateReport) -> str:
    """Format ProofGate report with ::sandbox-summary:: Markdown + JSON contract and tail annotations."""
    sorted_findings = _sort_findings(report.findings)
    lines: list[str] = []

    summary_lines: list[str] = [
        f"## ProofGate — {report.status.value}",
        "",
        f"- **Base revision:** `{report.base_revision[:12]}`",
        f"- **Files scanned:** `{report.files_scanned}`",
        f"- **Gate 1 (Static Integrity):** `{report.static_status.value}`",
        f"- **Gate 2 (Base-Oracle Replay):** `{report.oracle_status.value}`",
        f"- **Errors:** `{report.error_count}` | **Warnings:** `{report.warning_count}`",
        "",
    ]

    if report.status == GateStatus.ANALYSIS_ERROR and report.analysis_error:
        summary_lines.append(f"> **Analysis Error (Fail-Closed):** {report.analysis_error}")
        summary_lines.append("")

    if report.oracle_detail and report.oracle_detail.reason:
        counts = (
            f" (executed: {report.oracle_detail.tests_executed}, "
            f"passed: {report.oracle_detail.tests_passed}, "
            f"failed: {report.oracle_detail.tests_failed})"
            if report.oracle_detail.runner
            else ""
        )
        summary_lines.append(f"> **Base-Oracle Replay:** {report.oracle_detail.reason}{counts}")
        summary_lines.append("")

    if sorted_findings:
        summary_lines.extend(
            [
                "| Rule | Severity | Location | Finding |",
                "|---|---|---|---|",
            ]
        )
        for f in sorted_findings[:40]:
            loc = f"`{f.file}:{f.line}`"
            msg = f.message.replace("|", "\\|")
            summary_lines.append(f"| `{f.rule_id}` | {f.severity} | {loc} | {msg} |")
        if len(sorted_findings) > 40:
            summary_lines.append(f"| ... | — | — | {len(sorted_findings) - 40} additional finding(s) omitted |")
        summary_lines.append("")
    else:
        summary_lines.append("Analysis completed with no test integrity or configuration findings.")
        summary_lines.append("")

    if report.overrides:
        summary_lines.append("### Override Audit Trail")
        for ov in report.overrides:
            state = "ACCEPTED" if ov.accepted else f"REJECTED ({ov.rejection_reason})"
            summary_lines.append(f"- `{ov.rule_id}` — **{state}**: {ov.reason}")
        summary_lines.append("")

    contract_json = json.dumps(report.to_contract(), indent=2)
    summary_lines.extend(
        [
            "### Agent Repair Contract (MCP)",
            "```json",
            contract_json,
            "```",
        ]
    )

    summary_body = "\n".join(summary_lines)
    if len(summary_body.encode("utf-8")) > MAX_SUMMARY_BYTES:
        compact = report.to_contract()
        compact["findings"] = compact["findings"][:15]
        compact["truncated"] = True
        summary_body = "\n".join(
            [
                f"## ProofGate — {report.status.value}",
                f"Errors: {report.error_count} | Warnings: {report.warning_count}",
                "```json",
                json.dumps(compact, indent=2),
                "```",
            ]
        )

    lines.append("::sandbox-summary::")
    lines.append(summary_body)
    lines.append("::end-sandbox-summary::")

    for f in sorted_findings[:MAX_ANNOTATIONS]:
        level = f.severity if f.severity in {"error", "warning", "notice"} else "error"
        title = _escape_annotation(f"ProofGate [{f.rule_id}]")
        body = _escape_annotation(f"{f.message} Fix: {f.required_fix}")
        lines.append(f"::{level} file={f.file},line={f.line},title={title}::{body}")

    return "\n".join(lines) + "\n"


def render_json_output(report: GateReport) -> str:
    return json.dumps(report.to_contract(), indent=2) + "\n"
