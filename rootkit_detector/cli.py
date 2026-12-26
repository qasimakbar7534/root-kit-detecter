"""Command-line interface."""

import argparse
import json
import platform
import sys
from pathlib import Path

from . import __version__
from .filesystem import check_dev, check_known_traces, check_preload
from .integrity import check_baseline, check_packages, save_baseline
from .kernel import check_kernel_hooks, check_kernel_modules
from .model import ALERT, WARNING, Context, Result, SkipCheck, printable
from .network import check_hidden_ports, check_promiscuous
from .processes import check_disguised_processes, check_hidden_processes

CHECKS = {
    "processes": ("Hidden processes", check_hidden_processes),
    "disguised": ("Disguised processes", check_disguised_processes),
    "modules": ("Kernel modules", check_kernel_modules),
    "hooks": ("Hooked kernel functions", check_kernel_hooks),
    "preload": ("Preloaded libraries", check_preload),
    "traces": ("Known rootkit files", check_known_traces),
    "dev": ("Unexpected files in /dev", check_dev),
    "packages": ("System programs against their packages", check_packages),
    "baseline": ("System programs against your baseline", check_baseline),
    "ports": ("Hidden network ports", check_hidden_ports),
    "promisc": ("Traffic-capturing interfaces", check_promiscuous),
}


def run_check(name, ctx):
    title, function = CHECKS[name]
    result = Result(name, title)
    try:
        result.findings = function(ctx)
    except SkipCheck as reason:
        result.skipped = str(reason)
    except Exception as error:  # one broken check must not stop the others
        result.error = f"{type(error).__name__}: {error}"
    return result


def print_result(result):
    if result.error:
        state = "ERROR"
    elif result.skipped:
        state = "SKIPPED"
    elif any(f.severity in (ALERT, WARNING) for f in result.findings):
        state = "FOUND"
    else:
        state = "OK"
    print(f"[{state:^7}] {result.title}", flush=True)
    for note in (result.error, result.skipped):
        if note:
            print(f"          {printable(note)}")
    for finding in result.findings:
        print(f"          {finding.severity}: {printable(finding.message)}")


def check_names(text):
    names = [name.strip() for name in text.split(",") if name.strip()]
    unknown = [name for name in names if name not in CHECKS]
    if unknown or not names:
        raise argparse.ArgumentTypeError(
            f"unknown check: {', '.join(unknown) or '(none given)'}. Choose from {', '.join(CHECKS)}")
    return names


def build_parser():
    parser = argparse.ArgumentParser(prog="rootkit-detector", description="Check a Linux system for signs of a rootkit.")
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", metavar="COMMAND", required=True)

    scan = commands.add_parser("scan", help="run the checks")
    scan.add_argument("--only", type=check_names, metavar="CHECKS", help="run only these checks, separated by commas")
    scan.add_argument("--skip", type=check_names, metavar="CHECKS", default=[], help="leave out these checks")
    scan.add_argument("--json", action="store_true", help="print the results as JSON")

    baseline = commands.add_parser("baseline", help="record the hashes of system programs on a clean system")
    baseline.add_argument("--force", action="store_true", help="replace an existing baseline")

    for command in (scan, baseline):
        command.add_argument("--baseline-file", type=Path, default=Context.baseline, metavar="FILE",
                             help="where the baseline is kept (default: %(default)s)")
    commands.add_parser("list", help="list the checks")
    return parser


def scan_command(args):
    ctx = Context(baseline=args.baseline_file)
    names = [name for name in (args.only or CHECKS) if name not in args.skip]
    results = []
    if not args.json:
        print(f"Rootkit Detector {__version__} on {platform.node()}, Linux {platform.release()}")
        if not ctx.is_root:
            print("Not running as root, so some checks will be limited.")
        print()
    for name in names:
        results.append(run_check(name, ctx))
        if not args.json:
            print_result(results[-1])

    findings = [finding for result in results for finding in result.findings]
    alerts = sum(f.severity == ALERT for f in findings)
    warnings = sum(f.severity == WARNING for f in findings)
    skipped = sum(result.skipped is not None for result in results)
    errors = sum(result.error is not None for result in results)

    if args.json:
        print(json.dumps({
            "version": __version__, "host": platform.node(), "kernel": platform.release(), "root": ctx.is_root,
            "summary": {"alerts": alerts, "warnings": warnings, "skipped": skipped, "errors": errors},
            "results": [{"check": r.name, "title": r.title, "skipped": r.skipped, "error": r.error,
                         "findings": [vars(f) for f in r.findings]} for r in results],
        }, indent=2))
    else:
        print(f"\n{alerts} alerts, {warnings} warnings, {skipped} checks skipped, {errors} errors.")
        if not (alerts or warnings):
            print("The checks that ran found no signs of a rootkit. This does not prove the system is clean.")
    if alerts or warnings:
        return 1
    return 2 if errors else 0


def baseline_command(args):
    if args.baseline_file.exists() and not args.force:
        print(f"A baseline already exists at {args.baseline_file}. Use --force to replace it.", file=sys.stderr)
        return 2
    try:
        count = save_baseline(args.baseline_file)
    except OSError as error:
        print(f"Could not save the baseline: {error}. Run as root, or choose another --baseline-file.", file=sys.stderr)
        return 2
    print(f"Saved the hashes of {count} programs to {args.baseline_file}")
    return 0


def main(argv=None):
    args = build_parser().parse_args(argv)
    if not sys.platform.startswith("linux"):
        print("Rootkit Detector only works on Linux.", file=sys.stderr)
        return 2
    if args.command == "list":
        for name, (title, _) in CHECKS.items():
            print(f"{name:<10} {title}")
        return 0
    try:
        return scan_command(args) if args.command == "scan" else baseline_command(args)
    except KeyboardInterrupt:
        print("\nStopped.", file=sys.stderr)
        return 130
