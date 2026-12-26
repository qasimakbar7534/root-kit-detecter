"""Checks for preloaded libraries, known rootkit files and odd files in /dev."""

import os
import stat

from .model import ALERT, TEMP_DIRS, WARNING, Finding, SkipCheck, read_text

# Paths left by known rootkits, cross-checked against the rkhunter 1.4.6 database.
KNOWN_TRACES = {
    "Ebury": ("lib/libns2.so", "lib64/libns2.so", "lib/libns5.so", "lib64/libns5.so"),
    "Jynx": ("xochikit", "omgxochi"),
    "Jynx2": ("XxJynx",),
    "KBeast": ("usr/_h4x_",),
    "Knark": ("proc/knark",),
    "Phalanx": ("usr/share/.home.ph1", "etc/host.ph1", "bin/host.ph1"),
    "Phalanx2": ("etc/khubd.p2", "etc/lolzz.p2", "usr/lib/zupzz.p2"),
    "SuckIT": ("sbin/initsk12", "dev/sdhu0/tehdrakg", "usr/share/locale/sk/.sk12"),
    "t0rn": ("usr/src/.puta", "usr/info/.t0rn", "etc/ttyhash"),
}

# Hidden folders that older boot systems and containers create in /dev.
NORMAL_HIDDEN_DEV = {".udev", ".static", ".initramfs", ".lxc", ".lxd-mounts", ".incus-mounts"}


def check_preload(ctx):
    """A library in ld.so.preload is loaded into every program on the system."""
    path = ctx.root / "etc/ld.so.preload"
    if not os.path.lexists(path):
        return []
    findings = []
    if path.name not in os.listdir(path.parent):
        findings.append(Finding(ALERT, "/etc/ld.so.preload exists but is hidden from file listings"))
    text = read_text(path)
    if text is None:
        return findings + [Finding(WARNING, "/etc/ld.so.preload exists but cannot be read")]
    for line in text.splitlines():
        for library in line.split("#")[0].replace(":", " ").split():
            risky = library.startswith(TEMP_DIRS) or "/." in library
            findings.append(Finding(ALERT if risky else WARNING,
                                    f"/etc/ld.so.preload loads {library} into every program"))
    return findings


def check_known_traces(ctx):
    return [Finding(ALERT, f"/{path} exists, which is a known trace of the {rootkit} rootkit")
            for rootkit, paths in KNOWN_TRACES.items() for path in paths
            if os.path.lexists(ctx.root / path)]


def check_dev(ctx):
    """/dev should hold devices, not ordinary files."""
    if not ctx.dev.is_dir():
        raise SkipCheck(f"{ctx.dev} does not exist")
    findings = []
    for folder, subfolders, files in os.walk(ctx.dev):
        relative = os.path.relpath(folder, ctx.dev)
        shared_memory = relative.split(os.sep)[0] == "shm"
        if relative == ".":
            subfolders[:] = [d for d in subfolders if d not in {"pts", "mqueue", "hugepages"} | NORMAL_HIDDEN_DEV]
        if not shared_memory:
            findings += [Finding(WARNING, f"Hidden folder in /dev: {os.path.join(folder, name)}")
                         for name in subfolders if name.startswith(".")]
        for name in files:
            path = os.path.join(folder, name)
            try:
                mode = os.lstat(path).st_mode
            except OSError:
                continue
            if not stat.S_ISREG(mode):
                continue
            if not shared_memory:
                findings.append(Finding(WARNING, f"Ordinary file in /dev: {path}"))
            elif mode & 0o111:
                findings.append(Finding(WARNING, f"Program file in shared memory: {path}"))
    return findings
