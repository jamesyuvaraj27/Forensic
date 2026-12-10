"""Guards that sensitive and internal files can never be committed (public repository)."""

import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]

MUST_BE_IGNORED = [
    "evidence/case1/profile.zip",
    "dumps/vm1.raw",
    "memory.mem",
    "R5-OPEN.vmrs",
    "R5-OPEN.VMRS",
    "disk.E01",
    "paper.pdf",
    "CHROME.EXE-1234ABCD.pf",
    "Security.evtx",
    ".env",
    "lab/ACCOUNTS.md",
    "PROGRESS.md",
    "PRECAUTIONS.md",
    "IMPLEMENTATION_PLAN.md",
    "WORKFLOW.md",
    "CLAUDE.md",
]

MUST_BE_TRACKABLE = [
    "README.md",
    "pyproject.toml",
    "src/wmforensics/cli.py",
    "tests/test_cli.py",
    "tools/lab/Invoke-Collection.ps1",
    "tools/lab/guest/Collect-Artifacts.ps1",
    "tools/lab/README.md",
    "src/wmforensics/discover/browser_paths.json",
]


def _git_ignored(path: str) -> bool:
    res = subprocess.run(
        ["git", "check-ignore", "-q", "--no-index", path], cwd=ROOT, capture_output=True
    )
    return res.returncode == 0


pytestmark = pytest.mark.skipif(
    shutil.which("git") is None or not (ROOT / ".git").exists(),
    reason="git repository not available",
)


@pytest.mark.parametrize("path", MUST_BE_IGNORED)
def test_sensitive_and_internal_paths_are_ignored(path):
    assert _git_ignored(path), f"{path} must be gitignored"


@pytest.mark.parametrize("path", MUST_BE_TRACKABLE)
def test_deliverable_paths_are_not_ignored(path):
    assert not _git_ignored(path), f"{path} must be committable"
