"""Checks for hidden and disguised processes."""

import os
import re
import subprocess
import time

from .model import ALERT, INFO, TEMP_DIRS, WARNING, Finding, SkipCheck, read_text, run

KERNEL_THREAD_NAME = re.compile(
    rb"^\[?(kworker|kthreadd|ksoftirqd|kswapd|migration|rcu_|watchdogd|kdevtmpfs|khugepaged|kcompactd)"
)


def listed_pids(proc):
    return {int(name) for name in os.listdir(proc) if name.isdigit()}


def pid_exists(pid):
    """Ask the kernel directly. Signal 0 checks a PID without affecting it."""
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _hides_other_users(proc):
    for line in (read_text(proc / "self/mounts") or "").splitlines():
        fields = line.split()
        if len(fields) > 3 and fields[1] == "/proc" and fields[2] == "proc":
            return bool(re.search(r"\bhidepid=(?!0\b|off\b)", fields[3]))
    return False


def _unlisted(ctx, pids):
    """Return the PIDs that exist but are missing from the /proc listing."""
    listed = listed_pids(ctx.proc)
    unlisted = set()
    for pid in pids:
        if pid in listed or not pid_exists(pid):
            continue
        status = read_text(ctx.proc / str(pid) / "status") or ""
        group = re.search(r"^Tgid:\s*(\d+)", status, re.M)
        # Threads are never listed directly in /proc, so they are not hidden.
        if group and int(group.group(1)) != pid:
            continue
        unlisted.add(pid)
    return unlisted


def _missing_from_ps(ctx):
    before = listed_pids(ctx.proc)
    output = run("ps", "-e", "-o", "pid=").stdout
    after = listed_pids(ctx.proc)
    shown = {int(word) for word in output.split() if word.isdigit()}
    if not shown:
        raise OSError("ps returned nothing")
    return (before & after) - shown


def check_hidden_processes(ctx):
    if not ctx.is_root and _hides_other_users(ctx.proc):
        raise SkipCheck("/proc hides other users' processes, so this needs root")

    findings = []
    pid_max = int(read_text(ctx.proc / "sys/kernel/pid_max") or 32768)
    suspects = _unlisted(ctx, range(1, pid_max + 1))
    # Processes start and stop during the scan, so only report ones that stay hidden.
    for _ in range(2):
        if suspects:
            time.sleep(ctx.recheck_delay)
            suspects = _unlisted(ctx, suspects)
    for pid in sorted(suspects):
        name = (read_text(ctx.proc / str(pid) / "comm") or "unknown").strip()
        findings.append(Finding(ALERT, f"PID {pid} ({name}) is running but hidden from /proc"))

    try:
        missing = _missing_from_ps(ctx)
        if missing:
            time.sleep(ctx.recheck_delay)
            missing &= _missing_from_ps(ctx)
        for pid in sorted(missing):
            findings.append(Finding(ALERT, f"PID {pid} is in /proc but ps does not show it"))
    except (OSError, subprocess.TimeoutExpired):
        findings.append(Finding(INFO, "ps could not be run, so its output was not compared with /proc"))

    for line in (read_text(ctx.proc / "self/mounts") or "").splitlines():
        fields = line.split()
        if len(fields) > 1 and re.match(r"/proc/\d+(/|$)", fields[1]):
            findings.append(Finding(ALERT, f"Something is mounted over {fields[1]}, which hides that process"))
    return findings


def _from_temp_dir(path):
    return path.startswith(TEMP_DIRS)


def check_disguised_processes(ctx):
    findings = []
    unreadable = 0
    for pid in sorted(listed_pids(ctx.proc)):
        folder = ctx.proc / str(pid)
        try:
            exe = os.readlink(folder / "exe")
        except PermissionError:
            unreadable += 1
            continue
        except OSError:
            continue  # a kernel thread, or the process has ended

        try:
            command = (folder / "cmdline").read_bytes()
        except OSError:
            continue
        # Real kernel threads have no program file and an empty command line.
        if KERNEL_THREAD_NAME.match(command):
            name = command.split(b"\0")[0].decode(errors="replace")
            findings.append(Finding(WARNING, f"PID {pid} calls itself '{name}' like a kernel thread, but runs {exe}"))

        if exe.startswith("/memfd:"):
            findings.append(Finding(WARNING, f"PID {pid} runs from memory only, with no file on disk ({exe})"))
        elif _from_temp_dir(exe):
            findings.append(Finding(WARNING, f"PID {pid} runs from a temporary folder: {exe}"))
        elif exe.endswith(" (deleted)"):
            findings.append(Finding(INFO, f"PID {pid} runs a deleted file, which is common after updates: {exe}"))

        for entry in (read_text(folder / "environ") or "").split("\0"):
            if entry.startswith("LD_PRELOAD="):
                libraries = [lib for lib in re.split(r"[ :]", entry.partition("=")[2]) if lib]
                risky = any(_from_temp_dir(lib) or "/." in lib for lib in libraries)
                if libraries:
                    findings.append(Finding(WARNING if risky else INFO,
                                            f"PID {pid} loads extra libraries: {' '.join(libraries)}"))
    if unreadable:
        findings.append(Finding(INFO, f"{unreadable} processes could not be inspected (permission denied)"))
    return findings
