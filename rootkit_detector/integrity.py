"""Checks whether important system programs have been altered."""

import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
from datetime import datetime, timezone

from .model import ALERT, SAFE_ENV, WARNING, Finding, SkipCheck, run

# Programs that rootkits replace to hide themselves or steal passwords.
PROGRAMS = (
    "bash", "sh", "login", "su", "sudo", "passwd", "sshd", "ssh", "ls", "ps", "top", "find",
    "grep", "kill", "netstat", "ss", "lsof", "ip", "ifconfig", "lsmod", "modprobe", "insmod",
    "mount", "crontab", "systemctl", "dpkg", "rpm", "sha256sum", "md5sum",
)
PROGRAM_FOLDERS = re.compile(r"^/(usr/(local/)?)?(s?bin|lib\w*)/")
VERIFY_LINE = re.compile(r"^(missing|[.?\w]{8,9})\s+(?:([a-z])\s+)?(/.*)$")


def find_programs():
    """Return the real paths of the watched programs that are installed."""
    found = (shutil.which(name, path=SAFE_ENV["PATH"]) for name in PROGRAMS)
    return sorted({os.path.realpath(path) for path in found if path})


def parse_verify(output):
    """Read 'dpkg --verify' or 'rpm -V' output. Return (path, problem) pairs."""
    problems = []
    for line in output.splitlines():
        match = VERIFY_LINE.match(line)
        if not match:
            continue
        flags, kind, path = match.groups()
        if kind == "c" or not PROGRAM_FOLDERS.match(path):
            continue  # settings files are meant to be edited
        if flags == "missing":
            problems.append((path, "is missing"))
        elif flags[2] == "5":
            problems.append((path, "does not match the version its package installed"))
    return problems


def _verify_with_dpkg(paths):
    # Merged-/usr systems may record a file as /bin/x or /usr/bin/x, so ask for both.
    names = set(paths) | {p[4:] for p in paths if p.startswith("/usr/")}
    owners = run("dpkg", "-S", *sorted(names)).stdout
    packages = {owner.strip() for line in owners.splitlines() if ": /" in line and " by " not in line
                for owner in line.split(": /")[0].split(",")}
    return run("dpkg", "--verify", *sorted(packages)).stdout if packages else None


def _verify_with_rpm(paths):
    owners = run("rpm", "-qf", "--qf", "%{NAME}\\n", *paths).stdout
    packages = {line for line in owners.splitlines() if line and " " not in line}
    return run("rpm", "-V", *sorted(packages)).stdout if packages else None


def check_packages(ctx):
    paths = find_programs()
    for tool, verify in (("dpkg", _verify_with_dpkg), ("rpm", _verify_with_rpm)):
        if not shutil.which(tool, path=SAFE_ENV["PATH"]):
            continue
        try:
            output = verify(paths)
        except (OSError, subprocess.TimeoutExpired) as error:
            raise SkipCheck(f"{tool} could not finish: {error}") from error
        if output is not None:
            return [Finding(ALERT, f"{path} {problem}") for path, problem in parse_verify(output)]
    raise SkipCheck("no supported package manager (dpkg or rpm) manages these programs")


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as file:
        for block in iter(lambda: file.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def save_baseline(path, programs=None):
    """Record the current hashes. Returns how many programs were recorded."""
    hashes = {}
    for program in find_programs() if programs is None else programs:
        try:
            hashes[program] = sha256(program)
        except PermissionError:
            pass
    path.parent.mkdir(parents=True, exist_ok=True)
    data = {"created": datetime.now(timezone.utc).isoformat(timespec="seconds"), "sha256": hashes}
    # Write to a private temporary file first, so a crash cannot leave half a baseline.
    handle, temporary = tempfile.mkstemp(dir=path.parent, prefix=".baseline-")
    try:
        with os.fdopen(handle, "w") as file:
            json.dump(data, file, indent=2)
        os.replace(temporary, path)
    except BaseException:
        os.unlink(temporary)
        raise
    return len(hashes)


def check_baseline(ctx):
    try:
        saved = json.loads(ctx.baseline.read_text())
        created, hashes = saved["created"], dict(saved["sha256"])
    except FileNotFoundError:
        raise SkipCheck("no baseline saved yet. Create one with the 'baseline' command") from None
    except PermissionError:
        raise SkipCheck("the baseline can only be read by the user who saved it") from None
    except (ValueError, KeyError, TypeError):
        return [Finding(WARNING, f"The baseline file {ctx.baseline} is damaged")]
    findings = []
    for program, expected in sorted(hashes.items()):
        try:
            if sha256(program) != expected:
                findings.append(Finding(WARNING, f"{program} changed since the baseline of {created}. "
                                                 "Check whether you updated the system since then"))
        except FileNotFoundError:
            findings.append(Finding(WARNING, f"{program} is gone since the baseline of {created}"))
        except PermissionError:
            findings.append(Finding(WARNING, f"{program} could not be read to compare it"))
    return findings
