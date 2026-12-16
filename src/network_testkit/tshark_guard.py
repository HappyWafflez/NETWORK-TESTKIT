"""Accept one non-promiscuous TShark command, then exec it.

The installed copy is root-owned. It does not read the checkout, and it
does not widen the capture: one interface, one local BPF, at most 150 seconds.
"""

from __future__ import annotations

import ipaddress
import os
import re
import sys
from collections.abc import Callable
from pathlib import Path

MAX_DURATION_S = 150
FIELDS = (
    "frame.time_epoch",
    "tcp.stream",
    "tcp.seq",
    "ip.src",
    "ip.dst",
    "ipv6.src",
    "ipv6.dst",
    "tcp.srcport",
    "tcp.dstport",
    "tcp.payload",
)
_IFACE = re.compile(r"[A-Za-z0-9._:-]{1,15}")
_DURATION = re.compile(r"duration:([1-9][0-9]{0,2})")
_LOCAL_NETS = tuple(
    ipaddress.ip_network(item)
    for item in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "fc00::/7",
        "fe80::/10",
    )
)


class GuardError(ValueError):
    """The command is wider than one local, time-bounded capture."""


def _local(text: str) -> str:
    try:
        ip = ipaddress.ip_address(text)
    except ValueError as exc:
        raise GuardError("capture address is not one IP") from exc
    allowed = ip.is_loopback or ip.is_link_local or any(ip in net for net in _LOCAL_NETS)
    if ip.is_multicast or ip.is_unspecified or ip.is_reserved or not allowed:
        raise GuardError("capture address is not loopback, link-local, or private")
    return str(ip)


def _bpf(text: str) -> str:
    parts = text.split(" ")
    if (
        len(parts) != 9
        or parts[0] != "host"
        or parts[2] != "and"
        or parts[3] != "host"
        or parts[5] != "and"
        or parts[6] != "tcp"
        or parts[7] != "port"
    ):
        raise GuardError("capture filter is not one local TCP endpoint")
    local = _local(parts[1])
    renderer = _local(parts[4])
    if not parts[8].isdigit():
        raise GuardError("capture port is not a TCP port")
    port = int(parts[8])
    if not 1 <= port <= 65535:
        raise GuardError("capture port is not a TCP port")
    return f"host {local} and host {renderer} and tcp port {port}"


def validate_args(argv: list[str], *, iface_ok: Callable[[str], bool]) -> list[str]:
    """Return the exact TShark argument vector, including the binary path."""
    expected_tail: list[str] = []
    for field in FIELDS:
        expected_tail.extend(["-e", field])
    fixed = [
        "-o",
        "tcp.desegment_tcp_streams:FALSE",
        "-T",
        "fields",
        "-E",
        "separator=\t",
        "-E",
        "quote=n",
        "-E",
        "occurrence=f",
    ]
    if argv[:5] != ["/usr/bin/tshark", "-p", "-n", "-l", "-q"] or len(argv) < 11 or argv[5] != "-i":
        raise GuardError("tshark must be non-promiscuous, numeric, and quiet")
    iface = argv[6]
    if ".." in iface or not _IFACE.fullmatch(iface) or iface == "any" or not iface_ok(iface):
        raise GuardError("tshark interface is not one local device")
    match = _DURATION.fullmatch(argv[8]) if argv[7] == "-a" else None
    if match is None or not 1 <= int(match.group(1)) <= MAX_DURATION_S:
        raise GuardError("tshark duration must be 1 to 150 seconds")
    if argv[9] != "-f":
        raise GuardError("tshark arguments do not match the capture guard")
    bpf = _bpf(argv[10])
    head = ["/usr/bin/tshark", "-p", "-n", "-l", "-q", "-i", iface, "-a", argv[8], "-f", bpf]
    expected = [*head, *fixed, *expected_tail]
    if argv != expected:
        raise GuardError("tshark arguments do not match the capture guard")
    if any(item in argv for item in ("-w", "-I", "any")):
        raise GuardError("tshark writer, monitor mode, or any-interface is refused")
    return expected


def main(argv: list[str]) -> int:
    if os.geteuid() == 0:
        print("refusing to capture as root", file=sys.stderr)
        return 3
    if argv[1:] == ["--check"]:
        import grp

        if grp.getgrgid(os.getegid()).gr_name != "wireshark":
            print("per-run group is not wireshark", file=sys.stderr)
            return 3
        print(f"uid={os.geteuid()} group=wireshark")
        return 0
    try:
        command = validate_args(
            argv[1:],
            iface_ok=lambda name: Path("/sys/class/net", name).exists(),
        )
    except GuardError as exc:
        print(exc, file=sys.stderr)
        return 3
    os.execv(command[0], command)
    return 3
