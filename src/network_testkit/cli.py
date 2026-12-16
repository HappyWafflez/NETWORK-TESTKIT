"""Command line for one local AVTransport evidence capture."""

from __future__ import annotations

import argparse
import json
import shlex
import sys
from pathlib import Path

from network_testkit import __version__
from network_testkit.capture import run_capture, tshark_args
from network_testkit.privilege import PrivilegeError, assess
from network_testkit.scope import ScopeError, resolve
from network_testkit.smoke import run_smoke


def _capture_words(renderer: str, port: int, duration: int, ready: Path, stop: Path, out: Path) -> list[str]:
    return [
        sys.executable,
        "-m",
        "network_testkit",
        "capture",
        "--renderer",
        renderer,
        "--port",
        str(port),
        "--duration",
        str(duration),
        "--ready-file",
        str(ready),
        "--stop-file",
        str(stop),
        "--out",
        str(out),
    ]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="network_testkit")
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)

    capture = commands.add_parser("capture", help="capture one control endpoint until stop-file or duration")
    capture.add_argument("--renderer", required=True)
    capture.add_argument("--port", required=True, type=int)
    capture.add_argument("--duration", required=True, type=int)
    capture.add_argument("--ready-file", required=True, type=Path)
    capture.add_argument("--stop-file", required=True, type=Path)
    capture.add_argument("--out", required=True, type=Path)

    smoke = commands.add_parser("smoke", help="loopback GetTransportInfo plus one fault, then stop early")
    smoke.add_argument("--out", required=True, type=Path)

    commands.add_parser("prereq", help="print dumpcap privilege status")

    show = commands.add_parser("invocation", help="print the non-root commands without capturing")
    show.add_argument("--renderer", required=True)
    show.add_argument("--port", required=True, type=int)
    show.add_argument("--duration", required=True, type=int)
    show.add_argument("--ready-file", required=True, type=Path)
    show.add_argument("--stop-file", required=True, type=Path)
    show.add_argument("--out", required=True, type=Path)

    args = parser.parse_args(argv)
    if args.command == "prereq":
        try:
            print(json.dumps(assess(), indent=2, sort_keys=True))
        except PrivilegeError as exc:
            print(exc, file=sys.stderr)
            return 3
        return 0
    if args.command == "invocation":
        try:
            scope = resolve(args.renderer, args.port, args.duration)
            privilege = assess()
        except (ScopeError, PrivilegeError) as exc:
            print(exc, file=sys.stderr)
            return 5 if isinstance(exc, ScopeError) else 3
        script = _capture_words(scope.renderer, scope.port, scope.duration_s, args.ready_file, args.stop_file, args.out)
        prefix = privilege["argv_prefix"]
        if not isinstance(prefix, list):
            print("privilege prefix missing", file=sys.stderr)
            return 3
        print("external-script " + shlex.join(script))
        print("tshark " + shlex.join([*prefix, *tshark_args(scope)]))
        print(f"uid {privilege['uid']} per-run-group {privilege['per_run_group']}")
        return 0
    if args.command == "smoke":
        return run_smoke(args.out)
    return run_capture(
        renderer=args.renderer,
        port=args.port,
        duration=args.duration,
        ready_file=args.ready_file,
        stop_file=args.stop_file,
        out_dir=args.out,
    )
