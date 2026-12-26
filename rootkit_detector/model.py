"""Shared types and small helpers used by every check."""

import os
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional

INFO = "INFO"        # worth knowing, normal on many systems
WARNING = "WARNING"  # unusual, but has harmless explanations
ALERT = "ALERT"      # strong sign that something is hidden or altered

# Never trust the caller's PATH when running system tools as root.
SAFE_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}

# Places any user can write to. Programs rarely run from here legitimately.
TEMP_DIRS = ("/tmp/", "/var/tmp/", "/dev/shm/")


class SkipCheck(Exception):
    """Raised when a check cannot run on this system."""


@dataclass
class Finding:
    severity: str
    message: str


@dataclass
class Result:
    name: str
    title: str
    findings: List[Finding] = field(default_factory=list)
    skipped: Optional[str] = None
    error: Optional[str] = None


@dataclass
class Context:
    """Where to look. Tests point these paths at a fake system."""

    proc: Path = Path("/proc")
    sys: Path = Path("/sys")
    dev: Path = Path("/dev")
    root: Path = Path("/")
    baseline: Path = Path("/var/lib/rootkit-detector/baseline.json")
    is_root: bool = field(default_factory=lambda: os.geteuid() == 0)
    recheck_delay: float = 0.2


def read_text(path) -> Optional[str]:
    """Return a file's text, or None if it cannot be read."""
    try:
        return Path(path).read_text(errors="replace")
    except OSError:
        return None


def run(*command, timeout=300):
    """Run a system tool with a safe environment. Raises OSError if missing."""
    return subprocess.run(
        command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        text=True, errors="replace", env=SAFE_ENV, timeout=timeout, check=False,
    )


def printable(text: str) -> str:
    """Escape control characters, so a crafted name cannot alter the terminal."""
    return "".join(c if c.isprintable() else c.encode("unicode_escape").decode() for c in text)
