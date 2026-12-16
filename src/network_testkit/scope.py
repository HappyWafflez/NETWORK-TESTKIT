"""One local renderer control endpoint, and the capture window around it."""

from __future__ import annotations

import ipaddress
import json
import re
import subprocess
from dataclasses import dataclass

MAX_DURATION_S = 150
_IFACE = re.compile(r"[A-Za-z0-9._:-]{1,15}")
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


class ScopeError(ValueError):
    """The requested capture is wider than one local control endpoint."""


@dataclass(frozen=True)
class Scope:
    renderer: str
    local: str
    port: int
    interface: str
    duration_s: int
    bpf: str

    def as_dict(self) -> dict[str, object]:
        return {
            "renderer": self.renderer,
            "local": self.local,
            "port": self.port,
            "interface": self.interface,
            "duration_s": self.duration_s,
            "promiscuous": False,
            "bpf": self.bpf,
        }


def local_unicast(text: str) -> str:
    try:
        ip = ipaddress.ip_address(text.strip())
    except ValueError as exc:
        raise ScopeError("renderer must be one IP address") from exc
    allowed = ip.is_loopback or ip.is_link_local or any(ip in net for net in _LOCAL_NETS)
    if ip.is_multicast or ip.is_unspecified or ip.is_reserved or not allowed:
        raise ScopeError("renderer must be a loopback, link-local, or private unicast address")
    return str(ip)


def duration_seconds(value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= MAX_DURATION_S:
        raise ScopeError(f"duration must be an integer from 1 to {MAX_DURATION_S}")
    return value


def control_port(value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65535:
        raise ScopeError("port must be the renderer's AVTransport TCP port")
    return value


def bpf_for(local: str, renderer: str, port: int) -> str:
    local_unicast(local)
    local_unicast(renderer)
    control_port(port)
    return f"host {local} and host {renderer} and tcp port {port}"


def route_to(ip: str) -> tuple[str, str]:
    """Return (interface, local source) for one address. Never 'any'."""
    target = local_unicast(ip)
    try:
        raw = subprocess.check_output(["ip", "-json", "route", "get", target], text=True)
        rows = json.loads(raw)
    except (OSError, subprocess.CalledProcessError, json.JSONDecodeError) as exc:
        raise ScopeError(f"no route to {target}") from exc
    if not isinstance(rows, list) or not rows or not isinstance(rows[0], dict):
        raise ScopeError(f"no route to {target}")
    row = rows[0]
    dev = str(row.get("dev") or "")
    src = str(row.get("prefsrc") or row.get("src") or "")
    if not _IFACE.fullmatch(dev) or dev == "any":
        raise ScopeError("route did not choose one interface")
    try:
        local_unicast(src)
    except ScopeError as exc:
        raise ScopeError("route source is not a local address") from exc
    return dev, src


def resolve(renderer: str, port: int, duration: int) -> Scope:
    host = local_unicast(renderer)
    tcp = control_port(port)
    seconds = duration_seconds(duration)
    interface, local = route_to(host)
    return Scope(
        renderer=host,
        local=local,
        port=tcp,
        interface=interface,
        duration_s=seconds,
        bpf=bpf_for(local, host, tcp),
    )
