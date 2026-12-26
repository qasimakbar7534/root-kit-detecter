import io
import json
import os
import socket
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from rootkit_detector import cli, filesystem, integrity, kernel, network, processes
from rootkit_detector.model import ALERT, INFO, WARNING, Context, Finding, SkipCheck, printable


class FakeSystem(unittest.TestCase):
    """Gives each test an empty fake system to fill with files."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.ctx = Context(proc=self.root / "proc", sys=self.root / "sys", dev=self.root / "dev", root=self.root,
                           baseline=self.root / "baseline.json", is_root=True, recheck_delay=0)
        for name in ("proc", "sys", "dev", "etc"):
            (self.root / name).mkdir()

    def write(self, path, text=""):
        path = self.root / path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        return path

    def severities(self, findings):
        return [f.severity for f in findings]


class ProcessTests(FakeSystem):
    def scan(self, running, ps):
        self.write("proc/sys/kernel/pid_max", "50")
        ps_result = mock.Mock(stdout="\n".join(map(str, ps)))
        with mock.patch.object(processes, "pid_exists", lambda pid: pid in running), \
                mock.patch.object(processes, "run", return_value=ps_result):
            return processes.check_hidden_processes(self.ctx)

    def test_normal_processes_and_threads(self):
        self.write("proc/10/status", "Tgid:\t10\n")
        (self.root / "proc/11").mkdir()
        with mock.patch.object(processes, "listed_pids", return_value={10}):
            self.write("proc/11/status", "Tgid:\t10\n")  # a thread of process 10
            self.assertEqual(self.scan({10, 11}, [10]), [])

    def test_process_hidden_from_proc_listing(self):
        self.write("proc/20/status", "Tgid:\t20\n")
        self.write("proc/20/comm", "evil\n")
        with mock.patch.object(processes, "listed_pids", return_value={10}):
            findings = self.scan({10, 20}, [10])
        self.assertEqual(self.severities(findings), [ALERT])
        self.assertIn("20 (evil)", findings[0].message)

    def test_process_hidden_from_ps(self):
        self.write("proc/10/status")
        self.write("proc/12/status")
        findings = self.scan({10, 12}, [10])
        self.assertEqual(self.severities(findings), [ALERT])
        self.assertIn("PID 12", findings[0].message)

    def test_mount_over_process(self):
        self.write("proc/10/status")
        self.write("proc/self/mounts", "proc /proc proc rw 0 0\ntmpfs /proc/10 tmpfs rw 0 0\n")
        self.assertEqual(self.severities(self.scan({10}, [10])), [ALERT])

    def test_hidepid_without_root_is_skipped(self):
        self.ctx.is_root = False
        self.write("proc/self/mounts", "proc /proc proc rw,hidepid=2 0 0\n")
        with self.assertRaises(SkipCheck):
            processes.check_hidden_processes(self.ctx)

    def disguised(self, exe, cmdline="", environ=""):
        self.write("proc/30/cmdline", cmdline)
        self.write("proc/30/environ", environ)
        os.symlink(exe, self.root / "proc/30/exe")
        return self.severities(processes.check_disguised_processes(self.ctx))

    def test_ordinary_program(self):
        self.assertEqual(self.disguised("/usr/bin/bash", "bash\0"), [])

    def test_fake_kernel_thread(self):
        self.assertEqual(self.disguised("/usr/bin/evil", "[kworker/0:1]\0"), [WARNING])

    def test_program_in_memory(self):
        self.assertEqual(self.disguised("/memfd:x (deleted)", "x\0"), [WARNING])

    def test_program_in_temporary_folder(self):
        self.assertEqual(self.disguised("/tmp/x", "x\0"), [WARNING])

    def test_updated_program(self):
        self.assertEqual(self.disguised("/usr/bin/x (deleted)", "x\0"), [INFO])

    def test_preload_variable(self):
        self.assertEqual(self.disguised("/usr/bin/x", "x\0", "A=1\0LD_PRELOAD=/usr/lib/a.so\0"), [INFO])

    def test_preload_variable_from_temporary_folder(self):
        self.assertEqual(self.disguised("/usr/bin/x", "x\0", "LD_PRELOAD=/dev/shm/a.so\0"), [WARNING])


class KernelTests(FakeSystem):
    def modules(self, listed, in_sys, tainted=0):
        self.write("proc/modules", "".join(f"{name} 16384 0 - Live 0x0\n" for name in listed))
        self.write("proc/sys/kernel/tainted", str(tainted))
        for name, mark in in_sys.items():
            self.write(f"sys/module/{name}/initstate", "live\n")
            self.write(f"sys/module/{name}/taint", mark + "\n")
        self.write("sys/module/builtin/parameters/x")  # built in, so not in /proc/modules
        return self.severities(kernel.check_kernel_modules(self.ctx))

    def test_normal_modules(self):
        self.assertEqual(self.modules(["ext4", "rk808", "rootfs_helper"],
                                      {"ext4": "", "rk808": "", "rootfs_helper": ""}), [])

    def test_module_hidden_from_lsmod(self):
        self.assertEqual(self.modules(["ext4"], {"ext4": "", "secret": ""}), [ALERT])

    def test_module_hidden_from_sys(self):
        self.assertEqual(self.modules(["ext4", "secret"], {"ext4": ""}), [ALERT])

    def test_known_rootkit_name(self):
        self.assertEqual(self.modules(["diamorphine"], {"diamorphine": ""}), [ALERT])

    def test_unofficial_driver_is_only_information(self):
        self.assertEqual(self.modules(["nvidia"], {"nvidia": "POE"}, tainted=1 << 12 | 1 << 13), [INFO])

    def test_taint_without_a_visible_module(self):
        self.assertEqual(self.modules(["ext4"], {"ext4": ""}, tainted=1 << 12), [WARNING])

    def test_no_module_support(self):
        with self.assertRaises(SkipCheck):
            kernel.check_kernel_modules(self.ctx)

    def test_hooks(self):
        self.write("sys/kernel/tracing/enabled_functions",
                   "schedule (1) R\n__x64_sys_getdents64 (1) R I M\ntcp4_seq_show (1)\nsys_kill_helper (1)\n")
        self.assertEqual(self.severities(kernel.check_kernel_hooks(self.ctx)), [WARNING, WARNING])

    def test_hooks_unavailable(self):
        with self.assertRaises(SkipCheck):
            kernel.check_kernel_hooks(self.ctx)


class FilesystemTests(FakeSystem):
    def preload(self, text):
        self.write("etc/ld.so.preload", text)
        return self.severities(filesystem.check_preload(self.ctx))

    def test_no_preload(self):
        self.assertEqual(filesystem.check_preload(self.ctx), [])
        self.assertEqual(self.preload("# nothing here\n\n"), [])

    def test_preload(self):
        self.assertEqual(self.preload("/usr/lib/a.so /tmp/b.so\n/lib/.hidden/c.so"), [WARNING, ALERT, ALERT])

    def test_preload_hidden_from_listing(self):
        self.write("etc/ld.so.preload", "/usr/lib/a.so")
        with mock.patch.object(filesystem.os, "listdir", return_value=["passwd"]):
            self.assertEqual(self.severities(filesystem.check_preload(self.ctx)), [ALERT, WARNING])

    def test_known_traces(self):
        self.assertEqual(filesystem.check_known_traces(self.ctx), [])
        (self.root / "usr/_h4x_").mkdir(parents=True)
        findings = filesystem.check_known_traces(self.ctx)
        self.assertEqual(self.severities(findings), [ALERT])
        self.assertIn("KBeast", findings[0].message)

    def test_dev(self):
        self.write("dev/shm/data").chmod(0o600)
        self.write("dev/.udev/db")
        os.symlink("/proc/self/fd", self.root / "dev/fd")
        self.assertEqual(filesystem.check_dev(self.ctx), [])
        self.write("dev/shm/tool").chmod(0o755)
        self.write("dev/.x/config")
        self.assertEqual(self.severities(filesystem.check_dev(self.ctx)), [WARNING] * 3)


class IntegrityTests(FakeSystem):
    def test_reads_dpkg_and_rpm_output(self):
        output = ("??5?????? c /etc/bash.bashrc\n??5??????   /usr/bin/ls\nS.5....T.    /usr/bin/ps\n"
                  ".......T.    /usr/bin/top\nmissing     /usr/bin/ss\nmissing     /usr/share/doc/x\n")
        self.assertEqual([path for path, _ in integrity.parse_verify(output)],
                         ["/usr/bin/ls", "/usr/bin/ps", "/usr/bin/ss"])

    def test_baseline(self):
        with self.assertRaises(SkipCheck):
            integrity.check_baseline(self.ctx)
        same, changed, removed = (self.write(f"bin/{name}", name) for name in ("same", "changed", "removed"))
        self.assertEqual(integrity.save_baseline(self.ctx.baseline, [str(same), str(changed), str(removed)]), 3)
        self.assertEqual(self.ctx.baseline.stat().st_mode & 0o777, 0o600)
        self.assertEqual(integrity.check_baseline(self.ctx), [])
        changed.write_text("different")
        removed.unlink()
        self.assertEqual(self.severities(integrity.check_baseline(self.ctx)), [WARNING, WARNING])

    def test_damaged_baseline(self):
        for text in ("not json", "[]", '{"created": "x", "sha256": 5}'):
            self.write("baseline.json", text)
            self.assertEqual(self.severities(integrity.check_baseline(self.ctx)), [WARNING])


class NetworkTests(FakeSystem):
    HEADER = "  sl  local_address rem_address   st\n"

    def test_hidden_port(self):
        with socket.socket() as sock:
            sock.bind(("0.0.0.0", 0))
            sock.listen()
            port = sock.getsockname()[1]
            self.write("proc/net/udp", self.HEADER)
            self.write("proc/net/tcp", self.HEADER)
            findings = network.check_hidden_ports(self.ctx, [port])
            self.assertEqual(self.severities(findings), [WARNING])
            self.assertIn(f"TCP port {port} ", findings[0].message)
            self.write("proc/net/tcp", f"{self.HEADER}   0: 00000000:{port:04X} 00000000:0000 0A\n")
            self.assertEqual(network.check_hidden_ports(self.ctx, [port]), [])

    def test_promiscuous(self):
        self.write("sys/class/net/eth0/flags", "0x1103\n")
        self.write("sys/class/net/eth1/flags", "0x1003\n")
        self.write("sys/class/net/veth0/flags", "0x1103\n")
        self.write("sys/class/net/veth0/brport/state")
        findings = network.check_promiscuous(self.ctx)
        self.assertEqual(len(findings), 1)
        self.assertTrue(findings[0].message.startswith("eth0 "))


class CommandLineTests(unittest.TestCase):
    def run_cli(self, *args, **checks):
        output = io.StringIO()
        with mock.patch.dict(cli.CHECKS, checks), redirect_stdout(output), redirect_stderr(io.StringIO()):
            try:
                code = cli.main(list(args))
            except SystemExit as stop:
                code = stop.code
        return code, output.getvalue()

    def test_exit_codes(self):
        def broken(ctx):
            raise ValueError("oops")
        self.assertEqual(self.run_cli("scan", "--only", "dev", dev=("Dev", lambda ctx: []))[0], 0)
        self.assertEqual(self.run_cli("scan", "--only", "dev", dev=("Dev", lambda ctx: [Finding(INFO, "x")]))[0], 0)
        self.assertEqual(self.run_cli("scan", "--only", "dev", dev=("Dev", lambda ctx: [Finding(ALERT, "x")]))[0], 1)
        self.assertEqual(self.run_cli("scan", "--only", "dev", dev=("Dev", broken))[0], 2)
        self.assertEqual(self.run_cli("scan", "--only", "nonsense")[0], 2)

    def test_json(self):
        code, output = self.run_cli("scan", "--json", "--only", "dev", dev=("Dev", lambda ctx: [Finding(ALERT, "x")]))
        data = json.loads(output)
        self.assertEqual((code, data["summary"]["alerts"]), (1, 1))
        self.assertEqual(data["results"][0]["findings"], [{"severity": "ALERT", "message": "x"}])

    def test_baseline_is_not_replaced_by_accident(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "b.json")
            self.assertEqual(self.run_cli("baseline", "--baseline-file", path)[0], 0)
            self.assertEqual(self.run_cli("baseline", "--baseline-file", path)[0], 2)
            self.assertEqual(self.run_cli("baseline", "--force", "--baseline-file", path)[0], 0)

    def test_control_characters_are_escaped(self):
        self.assertEqual(printable("a\x1b[2Jb\n"), "a\\x1b[2Jb\\n")

    def test_runs_as_a_module(self):
        done = subprocess.run([sys.executable, "-m", "rootkit_detector", "list"], stdout=subprocess.PIPE, text=True,
                              cwd=Path(__file__).parent.parent)
        self.assertEqual(done.returncode, 0)
        self.assertIn("processes", done.stdout)


if __name__ == "__main__":
    unittest.main()
