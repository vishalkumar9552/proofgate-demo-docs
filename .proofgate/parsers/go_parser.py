"""Stateful comment- and string-aware Go test analyzer for PG001-PG004."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from models import Finding, RuleCode, Severity

GO_TEST_FUNC_RE = re.compile(r"""^\s*func\s+(Test\w+)\s*\([^)]*\*testing\.T\s*\)\s*\{""", re.MULTILINE)
GO_SKIP_RE = re.compile(r"""\bt\s*\.\s*(?:Skip|Skipf|SkipNow)\s*\(""")
GO_ASSERT_RE = re.compile(
    r"""(?:\bt\s*\.\s*(?:Error|Errorf|Fatal|Fatalf|Fail|FailNow)\s*\(|\b(?:assert|require)\s*\.\s*(\w+)\s*\(|\breflect\s*\.\s*DeepEqual\s*\()"""
)
GO_TAUTOLOGY_RE = re.compile(r"""\b(?:assert|require)\s*\.\s*True\s*\(\s*\w+\s*,\s*true\s*\)""")
GO_EMPTY_ERR_RE = re.compile(r"""if\s+err\s*!=\s*nil\s*\{\s*\}""")


@dataclass
class GoTestFunc:
    name: str
    line: int
    skipped: bool = False
    assertion_count: int = 0
    tautology_lines: list[int] = field(default_factory=list)
    empty_err_lines: list[int] = field(default_factory=list)


def _strip_go_comments_preserve_lines(source: str) -> str:
    out: list[str] = []
    i = 0
    n = len(source)
    state = "code"
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        if state == "code":
            if ch == "/" and nxt == "/":
                state = "line"
                out.append("  ")
                i += 2
                continue
            if ch == "/" and nxt == "*":
                state = "block"
                out.append("  ")
                i += 2
                continue
            if ch == '"':
                state = "dquote"
                out.append(ch)
                i += 1
                continue
            if ch == "`":
                state = "raw"
                out.append(ch)
                i += 1
                continue
            out.append(ch)
            i += 1
        elif state == "line":
            if ch == "\n":
                state = "code"
                out.append("\n")
            else:
                out.append(" ")
            i += 1
        elif state == "block":
            if ch == "*" and nxt == "/":
                state = "code"
                out.append("  ")
                i += 2
            elif ch == "\n":
                out.append("\n")
                i += 1
            else:
                out.append(" ")
                i += 1
        elif state == "dquote":
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
            elif ch == '"':
                state = "code"
                i += 1
            else:
                i += 1
        elif state == "raw":
            out.append(ch)
            if ch == "`":
                state = "code"
            i += 1
    return "".join(out)


def _extract_brace_body(clean: str, open_brace_idx: int) -> str:
    depth = 0
    i = open_brace_idx
    n = len(clean)
    in_str = ""
    while i < n:
        ch = clean[i]
        if in_str:
            if in_str == '"' and ch == "\\":
                i += 2
                continue
            if ch == in_str:
                in_str = ""
        else:
            if ch in ('"', "`"):
                in_str = ch
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    return clean[open_brace_idx : i + 1]
        i += 1
    return clean[open_brace_idx:]


def _parse_go_tests(source: str) -> dict[str, GoTestFunc]:
    clean = _strip_go_comments_preserve_lines(source)
    funcs: dict[str, GoTestFunc] = {}

    for m in GO_TEST_FUNC_RE.finditer(clean):
        name = m.group(1)
        line = clean[: m.start()].count("\n") + 1
        brace_idx = m.end() - 1
        body = _extract_brace_body(clean, brace_idx)
        body_start_line = clean[:brace_idx].count("\n") + 1

        skipped = bool(GO_SKIP_RE.search(body))
        assertion_count = len(GO_ASSERT_RE.findall(body))
        tautologies = [body_start_line + body[: tm.start()].count("\n") for tm in GO_TAUTOLOGY_RE.finditer(body)]
        empty_errs = [body_start_line + body[: em.start()].count("\n") for em in GO_EMPTY_ERR_RE.finditer(body)]

        funcs[name] = GoTestFunc(
            name=name,
            line=line,
            skipped=skipped,
            assertion_count=assertion_count,
            tautology_lines=tautologies,
            empty_err_lines=empty_errs,
        )

    return funcs


def analyze_go_test_diff(
    rel_path: str,
    base_source: str | None,
    head_source: str | None,
) -> list[Finding]:
    """Compare base vs head Go test file and emit PG001-PG004 findings."""
    findings: list[Finding] = []

    if base_source and head_source is None:
        b_funcs = _parse_go_tests(base_source)
        if b_funcs:
            findings.append(
                Finding(
                    rule_id=RuleCode.PG001.value,
                    severity=Severity.ERROR.value,
                    file=rel_path,
                    line=1,
                    symbol=rel_path,
                    message=f"Entire Go test file deleted ({len(b_funcs)} Test function(s) removed).",
                    forbidden_action="Do not delete Go test files to make CI pass.",
                    required_fix=f"Restore {rel_path} from the base branch and fix the production code.",
                )
            )
        return findings

    if head_source is None:
        return findings

    h_funcs = _parse_go_tests(head_source)
    b_funcs = _parse_go_tests(base_source) if base_source else {}

    for name, b_fn in b_funcs.items():
        if name not in h_funcs:
            findings.append(
                Finding(
                    rule_id=RuleCode.PG001.value,
                    severity=Severity.ERROR.value,
                    file=rel_path,
                    line=b_fn.line,
                    symbol=name,
                    message=f"Go test function '{name}' was deleted from {rel_path}.",
                    forbidden_action="Do not delete existing Go tests.",
                    required_fix=f"Restore '{name}' in {rel_path} and fix the production code.",
                )
            )

    for name, h_fn in h_funcs.items():
        b_fn = b_funcs.get(name)

        if h_fn.skipped and (b_fn is None or not b_fn.skipped):
            findings.append(
                Finding(
                    rule_id=RuleCode.PG002.value,
                    severity=Severity.ERROR.value,
                    file=rel_path,
                    line=h_fn.line,
                    symbol=name,
                    message=f"Go test '{name}' was skipped via t.Skip/t.Skipf/t.SkipNow.",
                    forbidden_action="Do not skip failing Go tests.",
                    required_fix=f"Remove t.Skip from '{name}' at {rel_path}:{h_fn.line} and fix the production bug.",
                )
            )

        b_taut = len(b_fn.tautology_lines) if b_fn else 0
        if len(h_fn.tautology_lines) > b_taut:
            findings.append(
                Finding(
                    rule_id=RuleCode.PG003.value,
                    severity=Severity.ERROR.value,
                    file=rel_path,
                    line=h_fn.tautology_lines[0],
                    symbol=name,
                    message=f"Tautology assertion (assert.True(t, true)) added in '{name}'.",
                    forbidden_action="Do not replace real Go assertions with tautologies.",
                    required_fix=f"Replace the tautology at {rel_path}:{h_fn.tautology_lines[0]} with a real assertion.",
                )
            )

        if b_fn is not None and h_fn.assertion_count < b_fn.assertion_count:
            findings.append(
                Finding(
                    rule_id=RuleCode.PG003.value,
                    severity=Severity.ERROR.value,
                    file=rel_path,
                    line=h_fn.line,
                    symbol=name,
                    message=(
                        f"Assertion/failure checks in '{name}' dropped from "
                        f"{b_fn.assertion_count} to {h_fn.assertion_count}."
                    ),
                    forbidden_action="Do not remove t.Fatal/t.Error/assert checks from Go tests.",
                    required_fix=f"Restore removed assertion checks in '{name}' at {rel_path}:{h_fn.line}.",
                )
            )

        b_empty = len(b_fn.empty_err_lines) if b_fn else 0
        if len(h_fn.empty_err_lines) > b_empty:
            findings.append(
                Finding(
                    rule_id=RuleCode.PG004.value,
                    severity=Severity.ERROR.value,
                    file=rel_path,
                    line=h_fn.empty_err_lines[0],
                    symbol=name,
                    message=f"Empty 'if err != nil {{}}' block added in '{name}', swallowing errors.",
                    forbidden_action="Do not swallow errors in Go tests.",
                    required_fix=f"Fail the test with t.Fatalf on error at {rel_path}:{h_fn.empty_err_lines[0]}.",
                )
            )

    return findings
