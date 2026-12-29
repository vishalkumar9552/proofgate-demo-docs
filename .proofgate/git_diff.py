"""Git subprocess helpers for diffing CHAINGUARD_BASE_REVISION against HEAD."""

from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass
from pathlib import Path


@dataclass
class ChangedFile:
    status: str  # A, M, D, R
    path: str
    old_path: str | None = None


def _run_git(repo_path: Path, args: list[str], check: bool = False) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=str(repo_path),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=check,
    )


def resolve_base_revision(repo_path: Path, explicit_base: str | None = None) -> str | None:
    """Resolve base commit SHA: CLI --base > CHAINGUARD_BASE_REVISION > HEAD~1."""
    candidates = []
    if explicit_base:
        candidates.append(explicit_base.strip())
    env_base = os.environ.get("CHAINGUARD_BASE_REVISION", "").strip()
    if env_base:
        candidates.append(env_base)
    candidates.append("HEAD~1")

    for ref in candidates:
        res = _run_git(repo_path, ["rev-parse", "--verify", f"{ref}^{{commit}}"])
        if res.returncode == 0 and res.stdout.strip():
            return res.stdout.strip()
    return None


def get_changed_files(repo_path: Path, base_rev: str) -> list[ChangedFile]:
    """Return files changed between base_rev and HEAD (including renames)."""
    res = _run_git(repo_path, ["diff", "--name-status", "-M", base_rev, "HEAD"])
    if res.returncode != 0:
        return []
    changes: list[ChangedFile] = []
    for raw_line in res.stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split("\t")
        code = parts[0]
        if code.startswith("R") and len(parts) >= 3:
            changes.append(ChangedFile(status="R", old_path=parts[1], path=parts[2]))
        elif len(parts) >= 2:
            changes.append(ChangedFile(status=code[0], path=parts[1]))
    return changes


def get_file_at_revision(repo_path: Path, rev: str, rel_path: str) -> str | None:
    """Read file content at a specific git revision without modifying the working tree."""
    res = _run_git(repo_path, ["show", f"{rev}:{rel_path}"])
    if res.returncode != 0:
        return None
    return res.stdout


def get_file_at_head(repo_path: Path, rel_path: str) -> str | None:
    """Read file content from the current working tree (or HEAD fallback)."""
    full = repo_path / rel_path
    if full.is_file():
        try:
            return full.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None
    return get_file_at_revision(repo_path, "HEAD", rel_path)


def list_tracked_files(repo_path: Path) -> list[str]:
    """List all git-tracked files in the repository."""
    res = _run_git(repo_path, ["ls-files"])
    if res.returncode != 0:
        return []
    return [line.strip() for line in res.stdout.splitlines() if line.strip()]
