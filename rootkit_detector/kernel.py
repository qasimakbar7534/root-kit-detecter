"""Checks for hidden kernel modules and hooked kernel functions."""

import re
import time

from .model import ALERT, INFO, WARNING, Finding, SkipCheck, read_text

KNOWN_ROOTKIT_MODULES = {
    "adore", "adore_ng", "diamorphine", "enyelkm", "ipsecs_kbeast_v1", "kbeast",
    "knark", "modhide", "reptile", "reptile_module", "suterusu",
}

# Kernel functions that rootkits hook to hide files, processes, ports and traffic.
HOOK_TARGETS = re.compile(
    r"(sys_getdents(64)?|sys_kill|(tcp|udp)[46]_seq_show|t?packet_rcv|sys_(init|finit|delete)_module)$"
)

TAINT_OUT_OF_TREE = 1 << 12
TAINT_UNSIGNED = 1 << 13


def _module_lists(ctx):
    text = read_text(ctx.proc / "modules")
    if text is None:
        raise SkipCheck("this kernel does not support loadable modules")
    listed = {line.split()[0] for line in text.splitlines() if line.strip()}
    # Only loadable modules have an initstate file. Built-in ones do not.
    in_sys = {path.parent.name for path in (ctx.sys / "module").glob("*/initstate")}
    return listed, in_sys


def check_kernel_modules(ctx):
    listed, in_sys = _module_lists(ctx)
    if listed ^ in_sys:
        # A module may have been loading or unloading. Compare again.
        time.sleep(ctx.recheck_delay)
        listed_again, in_sys_again = _module_lists(ctx)
        only_sys = (in_sys - listed) & (in_sys_again - listed_again)
        only_proc = (listed - in_sys) & (listed_again - in_sys_again)
    else:
        only_sys = only_proc = set()

    findings = [Finding(ALERT, f"Module '{name}' is loaded but hidden from /proc/modules (lsmod)")
                for name in sorted(only_sys)]
    findings += [Finding(ALERT, f"Module '{name}' is loaded but hidden from /sys/module")
                 for name in sorted(only_proc)]
    for name in sorted(listed | in_sys):
        if name.lower() in KNOWN_ROOTKIT_MODULES:
            findings.append(Finding(ALERT, f"Module '{name}' has the name of a known rootkit"))

    marks = {name: (read_text(ctx.sys / "module" / name / "taint") or "").strip()
             for name in listed | in_sys}
    forced = sorted(name for name, mark in marks.items() if "F" in mark)
    outside = sorted(name for name, mark in marks.items() if set(mark) & set("OE"))
    if forced:
        findings.append(Finding(WARNING, f"Modules loaded by force: {', '.join(forced)}"))
    if outside:
        findings.append(Finding(INFO, "Modules that are unsigned or not part of the official kernel "
                                      f"(normal for some drivers): {', '.join(outside)}"))
    tainted = int(read_text(ctx.proc / "sys/kernel/tainted") or 0)
    if tainted & (TAINT_OUT_OF_TREE | TAINT_UNSIGNED) and not outside:
        findings.append(Finding(WARNING, "The kernel recorded an unsigned or unofficial module that is no "
                                         "longer visible. It was either unloaded or is hiding"))
    return findings


def check_kernel_hooks(ctx):
    for folder in ("kernel/tracing", "kernel/debug/tracing"):
        text = read_text(ctx.sys / folder / "enabled_functions")
        if text is not None:
            break
    else:
        raise SkipCheck("the kernel's list of hooked functions is not available"
                        + ("" if ctx.is_root else " without root"))
    functions = {line.split()[0] for line in text.splitlines() if line.strip()}
    return [Finding(WARNING, f"Kernel function '{name}' is hooked. Rootkits do this, and so do some "
                             "security and monitoring tools")
            for name in sorted(functions) if HOOK_TARGETS.search(name)]
