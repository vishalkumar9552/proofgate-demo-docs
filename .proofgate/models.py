"""Core data structures for ProofGate findings, overrides, and gate reports."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class RuleCode(str, Enum):
    PG001 = "PG001"  # Deleted test functions or reduced test count
    PG002 = "PG002"  # Added skip / xfail / ignore markers
    PG003 = "PG003"  # Weakened assertions or tautology assertions
    PG004 = "PG004"  # Swallowed exceptions in test code
    PG005 = "PG005"  # Focus-locking (.only) or test-runner filter exclusions
    PG006 = "PG006"  # Self-mocking / theater tests mocking internal SUT
    PG007 = "PG007"  # Production test-input sniffing or premature exit
    PG008 = "PG008"  # CI workflow or AI agent instruction/MCP config tampering
    BASE_ORACLE_MISMATCH = "BASE_ORACLE_MISMATCH"  # Gate 2 behavioral regression


class Severity(str, Enum):
    ERROR = "error"
    WARNING = "warning"
    NOTICE = "notice"


class GateStatus(str, Enum):
    PASSED = "PASSED"
    FAILED = "FAILED"
    SKIPPED = "SKIPPED"


@dataclass
class Finding:
    rule_id: str
    severity: str
    file: str
    line: int
    symbol: str
    message: str
    forbidden_action: str
    required_fix: str
    before_snippet: str = ""
    after_snippet: str = ""
    overridden: bool = False
    override_reason: str = ""

    def to_contract_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "file": self.file,
            "line": self.line,
            "symbol": self.symbol,
            "message": self.message,
            "forbidden_action": self.forbidden_action,
            "required_fix": self.required_fix,
        }
        if self.before_snippet:
            payload["before_snippet"] = self.before_snippet
        if self.after_snippet:
            payload["after_snippet"] = self.after_snippet
        if self.overridden:
            payload["overridden"] = True
            payload["override_reason"] = self.override_reason
        return payload


@dataclass
class OverrideRecord:
    rule_id: str
    reason: str
    accepted: bool
    rejection_reason: str = ""


@dataclass
class OracleResult:
    status: GateStatus
    runner: str = ""
    reason: str = ""
    failed_tests: list[str] = field(default_factory=list)
    stdout_tail: str = ""


@dataclass
class GateReport:
    status: GateStatus
    base_revision: str
    static_status: GateStatus = GateStatus.SKIPPED
    oracle_status: GateStatus = GateStatus.SKIPPED
    findings: list[Finding] = field(default_factory=list)
    overrides: list[OverrideRecord] = field(default_factory=list)
    oracle_detail: OracleResult | None = None
    files_scanned: int = 0
    version: str = "1.0.0"

    @property
    def error_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.ERROR.value)

    @property
    def warning_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.WARNING.value)

    def to_contract(self) -> dict[str, Any]:
        failed_rules = sorted({f.rule_id for f in self.findings if f.severity == Severity.ERROR.value})
        sample_rule = failed_rules[0] if failed_rules else "PG003"
        override_hint = (
            f"If this test change reflects an intentional spec update by a human, add "
            f"'ProofGate-Override: {sample_rule} | <reason>' to the PR description."
        )
        if sample_rule == RuleCode.PG008.value:
            override_hint = (
                "PG008 (CI and agent-config tampering) cannot be overridden via PR trailer; "
                "revert the unsafe configuration change or have a repository maintainer review it."
            )
        contract: dict[str, Any] = {
            "tool": "proofgate",
            "version": self.version,
            "status": self.status.value,
            "base_revision": self.base_revision,
            "files_scanned": self.files_scanned,
            "gate_results": {
                "static_integrity": self.static_status.value,
                "base_oracle_replay": self.oracle_status.value,
            },
            "findings": [f.to_contract_dict() for f in self.findings],
            "override_hint": override_hint,
        }
        if self.overrides:
            contract["overrides"] = [asdict(o) for o in self.overrides]
        if self.oracle_detail is not None:
            contract["oracle_detail"] = {
                "status": self.oracle_detail.status.value,
                "runner": self.oracle_detail.runner,
                "reason": self.oracle_detail.reason,
                "failed_tests": self.oracle_detail.failed_tests[:10],
            }
        return contract
