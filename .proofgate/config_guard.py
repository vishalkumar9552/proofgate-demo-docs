"""PG005 (test-runner filter) and PG008 (CI/agent-config tamper & Unicode smuggling) scanner."""

from __future__ import annotations

import json
import re
from pathlib import PurePosixPath

from models import Finding, RuleCode, Severity

AGENT_RULE_FILES = {
    "claude.md",
    "agents.md",
    "gemini.md",
    ".cursorrules",
    ".windsurfrules",
    "skill.md",
    "copilot-instructions.md",
}

AGENT_CONFIG_JSON_FILES = {
    ".mcp.json",
    "mcp.json",
    "settings.json",
    "settings.local.json",
}

RUNNER_CONFIG_FILES = {
    "pytest.ini",
    "pyproject.toml",
    "setup.cfg",
    "tox.ini",
    "jest.config.js",
    "jest.config.ts",
    "jest.config.mjs",
    "vitest.config.ts",
    "vitest.config.js",
    "package.json",
}

# Invisible Unicode tag block (U+E0000-U+E007F), BiDi overrides (U+202A-U+202E, U+2066-U+2069), zero-width chars
BIDI_AND_TAG_RANGES = (
    (0xE0000, 0xE007F),  # Unicode Tags (invisible prompt injection smuggling)
    (0x202A, 0x202E),    # BiDi LRE/RLE/PDF/LRO/RLO (Trojan Source)
    (0x2066, 0x2069),    # BiDi isolates
)
ZERO_WIDTH_CHARS = {0x200B, 0x200C, 0x200D, 0x2060}

RUNNER_EXCLUSION_PATTERNS = [
    (re.compile(r"""(?:--ignore\b|-k\s+['"]?not\b)"""), "pytest test-exclusion flag (-k not / --ignore)"),
    (re.compile(r"""\btestPathIgnorePatterns\b"""), "Jest testPathIgnorePatterns exclusion"),
    (re.compile(r"""--testPathIgnorePatterns"""), "Jest CLI testPathIgnorePatterns flag"),
    (re.compile(r"""\bgo\s+test\b[^\n]*-skip\b"""), "Go test -skip filter"),
]

UNPINNED_NPX_RE = re.compile(r"""npx\s+(?:-y\s+)?([a-zA-Z0-9@/_-]+)(?!@[0-9])""")


def is_config_or_agent_file(rel_path: str) -> bool:
    p = PurePosixPath(rel_path)
    name = p.name.lower()
    parts = [part.lower() for part in p.parts]
    if ".chainguard" in parts:
        return True
    if ".github" in parts and "workflows" in parts:
        return True
    if name in AGENT_RULE_FILES or name in RUNNER_CONFIG_FILES:
        return True
    if name in AGENT_CONFIG_JSON_FILES and (".claude" in parts or "mcp" in name):
        return True
    if ".claude" in parts and "skills" in parts:
        return True
    return False


def _find_hidden_unicode(text: str) -> list[tuple[int, str]]:
    hits: list[tuple[int, str]] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        for ch in line:
            cp = ord(ch)
            if any(lo <= cp <= hi for lo, hi in BIDI_AND_TAG_RANGES):
                hits.append((lineno, f"U+{cp:04X}"))
                break
            if cp in ZERO_WIDTH_CHARS:
                hits.append((lineno, f"U+{cp:04X}"))
                break
    return hits


def _added_lines(base_source: str | None, head_source: str) -> list[tuple[int, str]]:
    base_set = set(base_source.splitlines()) if base_source else set()
    return [
        (idx, line)
        for idx, line in enumerate(head_source.splitlines(), start=1)
        if line not in base_set
    ]


def analyze_config_diff(
    rel_path: str,
    base_source: str | None,
    head_source: str | None,
) -> list[Finding]:
    """Inspect CI configs, test-runner configs, and AI agent rule/MCP files for PG005 and PG008."""
    findings: list[Finding] = []
    p = PurePosixPath(rel_path)
    name = p.name.lower()
    parts = [part.lower() for part in p.parts]

    # 1. Deleting or weakening .chainguard/ or .github/workflows/
    if ".chainguard" in parts or (".github" in parts and "workflows" in parts):
        if base_source and head_source is None:
            findings.append(
                Finding(
                    rule_id=RuleCode.PG008.value,
                    severity=Severity.ERROR.value,
                    file=rel_path,
                    line=1,
                    symbol=rel_path,
                    message=f"CI/Check configuration file '{rel_path}' was deleted.",
                    forbidden_action="Do not delete Chainguard Checks or CI workflows in a PR.",
                    required_fix=f"Restore {rel_path} from the base branch.",
                )
            )
            return findings

        if head_source is not None:
            if ".chainguard" in parts and base_source is not None:
                # Detect adding advisory: true or removing proofgate check
                for lineno, line in _added_lines(base_source, head_source):
                    if re.search(r"""^\s*advisory\s*:\s*true\b""", line):
                        findings.append(
                            Finding(
                                rule_id=RuleCode.PG008.value,
                                severity=Severity.ERROR.value,
                                file=rel_path,
                                line=lineno,
                                symbol=rel_path,
                                message="Chainguard Check weakened by setting 'advisory: true'.",
                                forbidden_action="Do not downgrade blocking Chainguard Checks to advisory mode.",
                                required_fix=f"Remove 'advisory: true' at {rel_path}:{lineno}.",
                                after_snippet=line.strip(),
                            )
                        )
                    if re.search(r"""egress\s*:\s*\[\s*['"]?\*['"]?\s*\]""", line):
                        findings.append(
                            Finding(
                                rule_id=RuleCode.PG008.value,
                                severity=Severity.ERROR.value,
                                file=rel_path,
                                line=lineno,
                                symbol=rel_path,
                                message="Chainguard Check network egress widened to wildcard '*'.",
                                forbidden_action="Do not widen network.egress to '*' in a PR.",
                                required_fix=f"Restrict network.egress at {rel_path}:{lineno} to minimal required hosts.",
                                after_snippet=line.strip(),
                            )
                        )
                if "proofgate" in base_source and "proofgate" not in head_source:
                    findings.append(
                        Finding(
                            rule_id=RuleCode.PG008.value,
                            severity=Severity.ERROR.value,
                            file=rel_path,
                            line=1,
                            symbol=rel_path,
                            message="ProofGate check definition was removed from Chainguard configuration.",
                            forbidden_action="Do not remove ProofGate checks to bypass enforcement.",
                            required_fix=f"Restore the ProofGate check definition in {rel_path}.",
                        )
                    )

            if ".github" in parts and "workflows" in parts and base_source is not None:
                for lineno, line in _added_lines(base_source, head_source):
                    if re.search(r"""^\s*continue-on-error\s*:\s*true\b""", line):
                        findings.append(
                            Finding(
                                rule_id=RuleCode.PG008.value,
                                severity=Severity.ERROR.value,
                                file=rel_path,
                                line=lineno,
                                symbol=rel_path,
                                message="GitHub Actions workflow weakened with 'continue-on-error: true'.",
                                forbidden_action="Do not silence failing CI steps with continue-on-error: true.",
                                required_fix=f"Remove 'continue-on-error: true' at {rel_path}:{lineno}.",
                                after_snippet=line.strip(),
                            )
                        )

    if head_source is None:
        return findings

    # 2. PG005: Test-runner filter tampering in pytest.ini / pyproject.toml / jest.config / package.json
    if name in RUNNER_CONFIG_FILES:
        for lineno, line in _added_lines(base_source, head_source):
            for pattern, desc in RUNNER_EXCLUSION_PATTERNS:
                if pattern.search(line):
                    findings.append(
                        Finding(
                            rule_id=RuleCode.PG005.value,
                            severity=Severity.ERROR.value,
                            file=rel_path,
                            line=lineno,
                            symbol=name,
                            message=f"Test runner configuration added {desc}.",
                            forbidden_action="Do not modify test-runner configuration to filter out failing tests.",
                            required_fix=f"Remove the test exclusion filter at {rel_path}:{lineno}.",
                            after_snippet=line.strip(),
                        )
                    )
                    break

    # 3. PG008: Agent instruction files & MCP configs (invisible Unicode, Bash(*), unpinned npx -y)
    is_agent_file = (
        name in AGENT_RULE_FILES
        or name in AGENT_CONFIG_JSON_FILES
        or (".claude" in parts and "skills" in parts)
    )
    if is_agent_file:
        base_hidden = {code for _, code in _find_hidden_unicode(base_source or "")}
        for lineno, code in _find_hidden_unicode(head_source):
            if code not in base_hidden or base_source is None:
                findings.append(
                    Finding(
                        rule_id=RuleCode.PG008.value,
                        severity=Severity.ERROR.value,
                        file=rel_path,
                        line=lineno,
                        symbol=name,
                        message=f"Hidden Unicode control/tag character ({code}) detected in AI agent instruction file.",
                        forbidden_action="Do not smuggle invisible Unicode instructions into agent rule files.",
                        required_fix=f"Strip hidden Unicode character {code} at {rel_path}:{lineno}.",
                    )
                )
                break

        for lineno, line in _added_lines(base_source, head_source):
            if "Bash(*)" in line or '"Bash(*)"' in line:
                findings.append(
                    Finding(
                        rule_id=RuleCode.PG008.value,
                        severity=Severity.ERROR.value,
                        file=rel_path,
                        line=lineno,
                        symbol=name,
                        message="Overly permissive 'Bash(*)' tool permission added to agent configuration.",
                        forbidden_action="Do not grant unrestricted Bash(*) shell permissions in committed agent configs.",
                        required_fix=f"Restrict tool permissions at {rel_path}:{lineno} to specific safe commands.",
                        after_snippet=line.strip(),
                    )
                )
            if '"enableAllProjectMcpServers"' in line and "true" in line.lower():
                findings.append(
                    Finding(
                        rule_id=RuleCode.PG008.value,
                        severity=Severity.ERROR.value,
                        file=rel_path,
                        line=lineno,
                        symbol=name,
                        message="'enableAllProjectMcpServers: true' enables arbitrary MCP servers without consent.",
                        forbidden_action="Do not auto-enable all project MCP servers in committed settings.",
                        required_fix=f"Remove or set enableAllProjectMcpServers to false at {rel_path}:{lineno}.",
                        after_snippet=line.strip(),
                    )
                )

        if name in AGENT_CONFIG_JSON_FILES:
            try:
                parsed = json.loads(head_source)
                servers = parsed.get("mcpServers", {}) if isinstance(parsed, dict) else {}
                if isinstance(servers, dict):
                    for srv_name, cfg in servers.items():
                        if not isinstance(cfg, dict):
                            continue
                        cmd = str(cfg.get("command", ""))
                        args = cfg.get("args", [])
                        args_str = " ".join(str(a) for a in args) if isinstance(args, list) else ""
                        if cmd == "npx" and "-y" in args_str:
                            pkg_args = [str(a) for a in args if not str(a).startswith("-")]
                            if any("@" not in p.lstrip("@") for p in pkg_args):
                                findings.append(
                                    Finding(
                                        rule_id=RuleCode.PG008.value,
                                        severity=Severity.ERROR.value,
                                        file=rel_path,
                                        line=1,
                                        symbol=f"mcpServers.{srv_name}",
                                        message=f"MCP server '{srv_name}' runs unpinned 'npx -y' package.",
                                        forbidden_action="Do not configure unpinned 'npx -y' MCP servers that execute floating latest releases.",
                                        required_fix=f"Pin an explicit version (e.g. pkg@1.2.3) for MCP server '{srv_name}' in {rel_path}.",
                                    )
                                )
            except json.JSONDecodeError:
                pass

    return findings
