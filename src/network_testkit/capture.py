"""Run one non-promiscuous TShark capture and write sanitized evidence."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import threading
import time
from pathlib import Path

from network_testkit.privilege import PrivilegeError, argv_prefix
from network_testkit.sanitize import Segment, evidence, parse_tshark_line
from network_testkit.scope import Scope, ScopeError, resolve

IFF_PROMISC = 0x100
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


class CaptureError(RuntimeError):
    def __init__(self, code: int, message: str) -> None:
        super().__init__(message)
        self.code = code


def tshark_args(scope: Scope) -> list[str]:
    if scope.duration_s > 150 or scope.interface in {"", "any"}:
        raise CaptureError(5, "refusing an unbounded capture")
    args = [
        "/usr/bin/tshark",
        "-p",
        "-n",
        "-l",
        "-q",
        "-i",
        scope.interface,
        "-a",
        f"duration:{scope.duration_s}",
        "-f",
        scope.bpf,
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
    for field in FIELDS:
        args.extend(["-e", field])
    if "-w" in args or "sudo" in args:
        raise CaptureError(5, "capture command gained a writer or a privilege prefix")
    return args


def _promisc(interface: str) -> bool:
    flags = int(Path(f"/sys/class/net/{interface}/flags").read_text().strip(), 16)
    return bool(flags & IFF_PROMISC)


def _descendants(pid: int) -> list[int]:
    children: dict[int, list[int]] = {}
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            text = (entry / "status").read_text()
        except OSError:
            continue
        ppid = 0
        for line in text.splitlines():
            if line.startswith("PPid:"):
                ppid = int(line.split()[1])
                break
        children.setdefault(ppid, []).append(int(entry.name))
    found: list[int] = []
    stack = [pid]
    while stack:
        current = stack.pop()
        for child in children.get(current, []):
            found.append(child)
            stack.append(child)
    return found


def _comm(pid: int) -> str:
    try:
        return Path(f"/proc/{pid}/comm").read_text().strip()
    except OSError:
        return ""


def _uids(pid: int) -> list[str]:
    text = Path(f"/proc/{pid}/status").read_text()
    for line in text.splitlines():
        if line.startswith("Uid:"):
            return line.split()[1:]
    return []


def _cmdline(pid: int) -> list[str]:
    raw = Path(f"/proc/{pid}/cmdline").read_bytes()
    return [part.decode("utf-8", "replace") for part in raw.split(b"\0") if part]


def _atomic(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(text)
    os.replace(temporary, path)


def _dumpcap_state(root_pid: int) -> tuple[int, int] | None:
    tshark_pid = 0
    dumpcap_pid = 0
    for pid in _descendants(root_pid):
        name = _comm(pid)
        if name == "tshark":
            tshark_pid = pid
        elif name == "dumpcap":
            dumpcap_pid = pid
    if not tshark_pid or not dumpcap_pid:
        return None
    for pid in (tshark_pid, dumpcap_pid):
        uids = _uids(pid)
        if not uids or any(item == "0" for item in uids):
            raise CaptureError(3, "capture process is running as root")
    command = _cmdline(dumpcap_pid)
    if "-p" not in command and "--no-promiscuous-mode" not in command:
        raise CaptureError(4, "dumpcap is not in non-promiscuous mode")
    return tshark_pid, dumpcap_pid


def run_capture(
    *,
    renderer: str,
    port: int,
    duration: int,
    ready_file: Path,
    stop_file: Path,
    out_dir: Path,
) -> int:
    if os.geteuid() == 0:
        print("refusing to capture as root")
        return 3
    if stop_file.exists():
        print("stop file already exists; remove it before starting")
        return 2
    try:
        scope = resolve(renderer, port, duration)
        prefix = argv_prefix()
        command = prefix + tshark_args(scope)
    except ScopeError as exc:
        print(exc)
        return 5
    except PrivilegeError as exc:
        print(exc)
        return 3
    except CaptureError as exc:
        print(exc)
        return exc.code

    out_dir.mkdir(parents=True, exist_ok=True)
    ready_file.parent.mkdir(parents=True, exist_ok=True)
    if ready_file.exists():
        ready_file.unlink()
    was_promisc = _promisc(scope.interface)
    segments: list[Segment] = []
    stderr_lines: list[str] = []
    lock = threading.Lock()
    stop_reason = "duration"
    signaled = False

    def on_signal(signum: int, _frame: object) -> None:
        nonlocal signaled
        signaled = True

    previous_int = signal.signal(signal.SIGINT, on_signal)
    previous_term = signal.signal(signal.SIGTERM, on_signal)
    process = subprocess.Popen(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        stdin=subprocess.DEVNULL,
        start_new_session=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )

    def read_stdout() -> None:
        assert process.stdout is not None
        for line in process.stdout:
            parsed = parse_tshark_line(line)
            if parsed is not None:
                with lock:
                    if len(segments) < 20000:
                        segments.append(parsed)

    def read_stderr() -> None:
        assert process.stderr is not None
        for line in process.stderr:
            with lock:
                if len(stderr_lines) < 40:
                    stderr_lines.append(line.strip())

    threads = (
        threading.Thread(target=read_stdout, daemon=True),
        threading.Thread(target=read_stderr, daemon=True),
    )
    for thread in threads:
        thread.start()

    armed = False
    tshark_pid = 0
    dumpcap_pid = 0
    deadline = time.monotonic() + 8
    try:
        while time.monotonic() < deadline and process.poll() is None:
            with lock:
                notes = list(stderr_lines)
            if any("permission" in note.lower() for note in notes):
                raise CaptureError(3, "dumpcap denied the capture")
            if not any("Capturing on" in note for note in notes):
                time.sleep(0.05)
                continue
            found = _dumpcap_state(process.pid)
            if found is None:
                time.sleep(0.05)
                continue
            tshark_pid, dumpcap_pid = found
            if _promisc(scope.interface) and not was_promisc:
                raise CaptureError(4, "interface entered promiscuous mode")
            ready = {
                "ready": True,
                "pid": process.pid,
                "tshark_pid": tshark_pid,
                "dumpcap_pid": dumpcap_pid,
                "uid": os.geteuid(),
                "tshark_uid": int(_uids(tshark_pid)[0]),
                "dumpcap_uid": int(_uids(dumpcap_pid)[0]),
                "promiscuous": False,
                "renderer": scope.renderer,
                "port": scope.port,
                "interface": scope.interface,
                "duration_s": scope.duration_s,
            }
            _atomic(ready_file, json.dumps(ready, sort_keys=True) + "\n")
            armed = True
            break
        if not armed:
            detail = ""
            with lock:
                if stderr_lines:
                    detail = stderr_lines[-1][:180]
            raise CaptureError(4, detail or "capture did not become ready")

        while process.poll() is None:
            if signaled:
                stop_reason = "signal"
                os.killpg(process.pid, signal.SIGINT)
                break
            if stop_file.exists():
                stop_reason = "stop-file"
                os.killpg(process.pid, signal.SIGINT)
                break
            time.sleep(0.05)
        try:
            process.wait(timeout=8)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=3)
        for thread in threads:
            thread.join(timeout=2)
        with lock:
            taken = list(segments)
        rows, digested = evidence(
            taken,
            local=scope.local,
            renderer=scope.renderer,
            port=scope.port,
        )
        timeline = "".join(json.dumps(row, sort_keys=True) + "\n" for row in rows)
        summary = {
            "stopped": stop_reason,
            "duration_s": scope.duration_s,
            "scope": scope.as_dict(),
            "invocation": command,
            "processes": {
                "tshark_pid": tshark_pid,
                "dumpcap_pid": dumpcap_pid,
                "tshark_uid": ready["tshark_uid"],
                "dumpcap_uid": ready["dumpcap_uid"],
                "promiscuous": bool(_promisc(scope.interface) and not was_promisc),
            },
            **digested,
        }
        _atomic(out_dir / "timeline.jsonl", timeline)
        _atomic(out_dir / "summary.json", json.dumps(summary, indent=2, sort_keys=True) + "\n")
        print(f"wrote {out_dir / 'timeline.jsonl'} stopped={stop_reason} pairs={len(summary['pairs'])}")
        return 0
    except CaptureError as exc:
        print(exc)
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=3)
        return exc.code
    finally:
        signal.signal(signal.SIGINT, previous_int)
        signal.signal(signal.SIGTERM, previous_term)
        if ready_file.exists():
            ready_file.unlink()
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=3)
