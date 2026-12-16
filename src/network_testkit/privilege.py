"""Distro dumpcap capabilities, with a per-run wireshark group and no root TShark."""

from __future__ import annotations

import grp
import os
import pwd
import shutil
import stat
import subprocess
from pathlib import Path

DUMPCAP = Path("/usr/bin/dumpcap")
TSHARK = Path("/usr/bin/tshark")
GUARD = Path("/usr/local/sbin/network-testkit-tshark")
GUARD_LIB = Path("/usr/local/lib/network-testkit/tshark_guard.py")


class PrivilegeError(RuntimeError):
    """Capture would need a broader grant than a per-run dumpcap group."""


def _getcap() -> str:
    found = shutil.which("getcap")
    if found:
        return found
    for candidate in ("/usr/sbin/getcap", "/sbin/getcap"):
        if os.access(candidate, os.X_OK):
            return candidate
    return ""


def _caps(path: Path) -> str:
    getcap = _getcap()
    if not getcap:
        return ""
    result = subprocess.run([getcap, str(path)], check=False, capture_output=True, text=True)
    text = result.stdout.strip()
    prefix = str(path)
    if text.startswith(prefix):
        return text[len(prefix) :].strip()
    return text


def _distro_bin(path: Path) -> Path:
    if not path.is_file():
        raise PrivilegeError(f"missing distro binary {path}")
    resolved = path.resolve()
    if not resolved.is_relative_to(Path("/usr")):
        raise PrivilegeError(f"{path} does not resolve inside /usr")
    if path.stat().st_mode & stat.S_ISUID:
        raise PrivilegeError(f"{path} is setuid")
    with path.open("rb") as handle:
        if handle.read(2) == b"#!":
            raise PrivilegeError(f"{path} is a script")
    return path


def _root_unwritable(path: Path) -> bool:
    if path.is_symlink():
        return False
    try:
        info = path.stat()
    except OSError:
        return False
    mode = stat.S_IMODE(info.st_mode)
    return info.st_uid == 0 and not mode & 0o022 and not info.st_mode & (stat.S_ISUID | stat.S_ISGID)


def guard_ready() -> bool:
    """True when the root-owned guard is the only per-run capture entry."""
    if not GUARD.exists() and not GUARD_LIB.exists():
        return False
    required = (
        Path("/usr/local"),
        Path("/usr/local/sbin"),
        Path("/usr/local/lib"),
        GUARD_LIB.parent,
        GUARD,
        GUARD_LIB,
    )
    if not all(_root_unwritable(path) for path in required) or not os.access(GUARD, os.X_OK):
        raise PrivilegeError("capture guard is not a root-owned unwritable executable")
    return True


def assess() -> dict[str, object]:
    """Describe the capture grant. Raise when it is broader than dumpcap's group."""
    if os.geteuid() == 0:
        raise PrivilegeError("refusing to capture as root")
    tshark = _distro_bin(TSHARK)
    dumpcap = _distro_bin(DUMPCAP)
    if _caps(tshark):
        raise PrivilegeError("tshark has file capabilities; only dumpcap may")
    info = dumpcap.stat()
    mode = stat.S_IMODE(info.st_mode)
    if mode & 0o001:
        raise PrivilegeError("dumpcap is world-executable")
    if info.st_mode & stat.S_ISUID:
        raise PrivilegeError("dumpcap is setuid; file capabilities are required")
    caps = _caps(dumpcap)
    if "cap_net_raw" not in caps or "cap_net_admin" not in caps:
        raise PrivilegeError("dumpcap is missing cap_net_raw and cap_net_admin")
    group = grp.getgrgid(info.st_gid).gr_name
    user = pwd.getpwuid(os.geteuid()).pw_name
    permanent = False
    try:
        permanent = info.st_gid in os.getgroups()
    except OSError:
        permanent = False
    per_run = not os.access(dumpcap, os.X_OK)
    guarded = guard_ready()
    if guarded or per_run:
        if group != "wireshark" or not mode & 0o010:
            raise PrivilegeError("dumpcap is not limited to the wireshark group")
        if guarded:
            prefix = ["sudo", "-n", "-u", user, "-g", "wireshark", "--", str(GUARD)]
            probe = subprocess.run(prefix + ["--check"], check=False, capture_output=True, text=True)
            if probe.returncode != 0 or probe.stdout.strip() != f"uid={os.geteuid()} group=wireshark":
                raise PrivilegeError("per-run capture guard did not stay the calling user in group wireshark")
        else:
            prefix = ["sudo", "-n", "-u", user, "-g", "wireshark", "--"]
            uid = subprocess.run(prefix + ["id", "-u"], check=False, capture_output=True, text=True)
            name = subprocess.run(prefix + ["id", "-gn"], check=False, capture_output=True, text=True)
            if uid.returncode != 0 or uid.stdout.strip() in {"", "0"} or uid.stdout.strip() != str(os.geteuid()):
                raise PrivilegeError("per-run wireshark group did not stay the calling user")
            if name.returncode != 0 or name.stdout.strip() != "wireshark":
                raise PrivilegeError("per-run group context is not wireshark")
    else:
        prefix = []
    return {
        "uid": os.geteuid(),
        "user": user,
        "tshark": str(tshark),
        "dumpcap": str(dumpcap),
        "dumpcap_mode": oct(mode),
        "dumpcap_group": group,
        "dumpcap_caps": caps,
        "permanent_wireshark_group": permanent,
        "per_run_group": per_run,
        "guard": guarded,
        "argv_prefix": prefix,
    }


def argv_prefix() -> list[str]:
    assessed = assess()
    prefix = assessed["argv_prefix"]
    if not isinstance(prefix, list) or not all(isinstance(item, str) for item in prefix):
        raise PrivilegeError("internal prefix was not a command list")
    return list(prefix)
