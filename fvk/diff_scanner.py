"""Incremental scan of added Git diff lines (`fvk --staged` / `fvk --diff`)."""

from __future__ import annotations

import re
import shutil

# Git diff is executed with a fixed argv list and shell=False.
import subprocess  # nosec B404
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional

from fvk.scanner import scan_file

DIFF_FILE_RE = re.compile(r"^\+\+\+ b/(.+)$")
HUNK_HEADER_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


def scan_git_diff(
    repo_path: Path,
    staged: bool = True,
    diff_ref: Optional[str] = None,
    entropy_threshold: float = 4.6,
    ll_threshold: float = -4.45,
    config: Optional[Dict[str, Any]] = None,
) -> List[Dict[str, Any]]:
    """Scan only newly added lines; a Git execution error is never reported as clean."""
    repo_path = repo_path.resolve()
    if not repo_path.exists():
        raise FileNotFoundError("Git scan path does not exist: {0}".format(repo_path))
    git_binary = shutil.which("git")
    if not git_binary:
        raise RuntimeError("Git executable was not found on PATH")
    command = [git_binary, "-C", str(repo_path), "diff", "--no-ext-diff", "-U0"]
    if staged:
        command.append("--cached")
    elif diff_ref:
        if diff_ref.startswith("-"):
            raise ValueError("Git diff reference must not begin with an option prefix")
        command.append(diff_ref)
    else:
        raise ValueError("A Git diff reference is required when staged=False")

    try:
        result = subprocess.run(command, capture_output=True, text=True, check=True)  # nosec B603
    except (subprocess.CalledProcessError, FileNotFoundError) as exc:
        raise RuntimeError("Unable to read Git diff: {0}".format(exc)) from exc

    findings: List[Dict[str, Any]] = []
    current_file = ""
    current_line = 0
    with tempfile.TemporaryDirectory(prefix="fvk-diff-") as temporary_dir:
        temp_root = Path(temporary_dir)
        counter = 0
        for raw_line in result.stdout.splitlines():
            file_match = DIFF_FILE_RE.match(raw_line)
            if file_match:
                current_file = file_match.group(1)
                continue
            if raw_line.startswith("+++ /dev/null"):
                current_file = ""
                continue
            hunk_match = HUNK_HEADER_RE.match(raw_line)
            if hunk_match:
                current_line = int(hunk_match.group(1))
                continue
            if not raw_line.startswith("+") or raw_line.startswith("+++"):
                if raw_line.startswith(" "):
                    current_line += 1
                continue

            added_code = raw_line[1:]
            if current_file and added_code.strip():
                counter += 1
                suffix = Path(current_file).suffix or ".txt"
                temp_file = temp_root / ("line-{0}{1}".format(counter, suffix))
                with temp_file.open("w", encoding="utf-8", newline="\n") as stream:
                    stream.write(added_code + "\n")
                try:
                    line_findings = scan_file(
                        temp_file,
                        entropy_threshold=entropy_threshold,
                        ll_threshold=ll_threshold,
                        config=config,
                        project_root=repo_path,
                        display_path=current_file,
                        start_line=current_line,
                    )
                    for item in line_findings:
                        item["file"] = current_file
                        findings.append(item)
                finally:
                    temp_file.unlink(missing_ok=True)
            current_line += 1

    return findings
