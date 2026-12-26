"""Checks for hidden ports and network interfaces that capture traffic."""

import errno
import socket
import time

from .model import WARNING, Finding, SkipCheck, read_text

IFF_PROMISC = 0x100


def visible_ports(ctx, protocol):
    """Return the ports the kernel lists as in use, as netstat and ss would show."""
    ports = set()
    tables = [read_text(ctx.proc / "net" / name) for name in (protocol, protocol + "6")]
    if tables[0] is None:
        raise SkipCheck("the kernel's list of connections is not available")
    for table in tables:
        for line in (table or "").splitlines()[1:]:
            ports.add(int(line.split()[1].rpartition(":")[2], 16))
    return ports


def port_in_use(port, kind):
    """Try to take the port. If the kernel says it is in use, something holds it."""
    for family, address in ((socket.AF_INET, "0.0.0.0"), (socket.AF_INET6, "::")):
        try:
            with socket.socket(family, kind) as sock:
                if family == socket.AF_INET6:
                    sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                sock.bind((address, port))
        except OSError as error:
            if error.errno == errno.EADDRINUSE:
                return True
    return False


def check_hidden_ports(ctx, ports=range(1, 65536)):
    findings = []
    for protocol, kind in (("tcp", socket.SOCK_STREAM), ("udp", socket.SOCK_DGRAM)):
        visible = visible_ports(ctx, protocol)
        suspects = [port for port in ports if port not in visible and port_in_use(port, kind)]
        # Connections open and close during the scan, so look again before reporting.
        for _ in range(2):
            if suspects:
                time.sleep(ctx.recheck_delay)
                visible = visible_ports(ctx, protocol)
                suspects = [port for port in suspects if port not in visible and port_in_use(port, kind)]
        findings += [Finding(WARNING, f"{protocol.upper()} port {port} is in use but not listed by the kernel. "
                                      "A program that reserved it without listening can also cause this")
                     for port in suspects]
    return findings


def check_promiscuous(ctx):
    findings = []
    for interface in sorted((ctx.sys / "class/net").glob("*")):
        flags = int((read_text(interface / "flags") or "0").strip(), 16)
        # Interfaces that belong to a bridge (Docker, virtual machines) always do this.
        if flags & IFF_PROMISC and not (interface / "brport").exists():
            findings.append(Finding(WARNING, f"{interface.name} is capturing all network traffic. This is "
                                             "expected if you are running a tool such as tcpdump or Wireshark"))
    return findings
