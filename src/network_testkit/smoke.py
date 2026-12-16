"""Loopback smoke: two AVTransport actions, early stop, no media URI."""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

FAULT_TEXT = "synthetic-fault-text"
AV = "urn:schemas-upnp-org:service:AVTransport:1"


def _soap(body: str) -> bytes:
    return (
        '<?xml version="1.0"?>'
        '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/">'
        f"<s:Body>{body}</s:Body></s:Envelope>"
    ).encode()


def _http(status: int, reason: str, body: bytes) -> bytes:
    head = (
        f"HTTP/1.1 {status} {reason}\r\n"
        'Content-Type: text/xml; charset="utf-8"\r\n'
        f"Content-Length: {len(body)}\r\n"
        "Connection: keep-alive\r\n"
        "\r\n"
    ).encode()
    return head + body


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args: object) -> None:
        return

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length:
            self.rfile.read(length)
        action = (self.headers.get("SOAPAction") or "").strip().strip('"')
        name = action.rsplit("#", 1)[-1]
        if name == "GetTransportInfo":
            body = _soap(
                f'<u:GetTransportInfoResponse xmlns:u="{AV}">'
                '<CurrentTransportState u:val="STOPPED"/>'
                "<CurrentSpeed>1</CurrentSpeed>"
                "</u:GetTransportInfoResponse>"
            )
            raw = _http(200, "OK", body)
            cut = raw.find(b"STOPPED")
            self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            self.connection.sendall(raw[:cut])
            time.sleep(0.05)
            self.connection.sendall(raw[cut:])
            return
        if name == "GetCurrentTransportActions":
            body = _soap(
                f'<u:GetCurrentTransportActionsResponse xmlns:u="{AV}">'
                "<Actions>Play, Pause, VendorOnly, Stop</Actions>"
                "</u:GetCurrentTransportActionsResponse>"
            )
            self.connection.sendall(_http(200, "OK", body))
            return
        if name == "GetPositionInfo":
            body = _soap(
                f'<u:GetPositionInfoResponse xmlns:u="{AV}">'
                '<RelTime u:val="0:00:12"/>'
                "<TrackURI>http://192.0.2.10/example-clip.mp4</TrackURI>"
                "</u:GetPositionInfoResponse>"
            )
            raw = _http(200, "OK", body)
            cut = raw.find(b"0:00:12") + 4
            self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            self.connection.sendall(raw[:cut])
            time.sleep(0.05)
            self.connection.sendall(raw[cut:])
            return
        if name == "Play":
            self.connection.sendall(_http(200, "OK", _soap("")))
            return
        body = _soap(
            "<s:Fault><faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring>"
            '<detail><UPnPError xmlns="urn:schemas-upnp-org:control-1-0">'
            f"<errorCode>401</errorCode><errorDescription>{FAULT_TEXT}</errorDescription>"
            "</UPnPError></detail></s:Fault>"
        )
        raw = _http(500, "Internal Server Error", body)
        cut = raw.find(b"<errorCode>") + len(b"<errorCode>")
        self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.connection.sendall(raw[:cut])
        time.sleep(0.05)
        self.connection.sendall(raw[cut:])


def run_smoke(out_dir: Path) -> int:
    out_dir.mkdir(parents=True, exist_ok=True)
    ready = out_dir / "ready.json"
    stop = out_dir / "stop"
    for path in (ready, stop):
        if path.exists():
            path.unlink()
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = int(server.server_address[1])
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    src = Path(__file__).resolve().parents[1]
    command = [
        sys.executable,
        "-m",
        "network_testkit",
        "capture",
        "--renderer",
        "127.0.0.1",
        "--port",
        str(port),
        "--duration",
        "150",
        "--ready-file",
        str(ready),
        "--stop-file",
        str(stop),
        "--out",
        str(out_dir),
    ]
    env = os.environ.copy()
    env["PYTHONPATH"] = str(src) + os.pathsep + env.get("PYTHONPATH", "")
    started = time.monotonic()
    process = subprocess.Popen(command, cwd=src.parent, env=env)
    try:
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline and not ready.exists():
            if process.poll() is not None:
                print("capture exited before ready", file=sys.stderr)
                return process.returncode or 4
            time.sleep(0.05)
        if not ready.exists():
            print("ready file was not written", file=sys.stderr)
            return 4
        _exchange(port)
        time.sleep(0.5)
        stop.write_text("stop\n")
        try:
            code = process.wait(timeout=20)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=3)
            print("capture did not stop early", file=sys.stderr)
            return 4
        elapsed = time.monotonic() - started
        if code != 0:
            print(f"capture exit {code}", file=sys.stderr)
            return code
        if elapsed >= 25:
            print("capture used the duration cap instead of the stop file", file=sys.stderr)
            return 4
        summary = json.loads((out_dir / "summary.json").read_text())
        blob = (out_dir / "timeline.jsonl").read_text() + (out_dir / "summary.json").read_text()
        if FAULT_TEXT in blob or "http://" in blob:
            print("sanitized output retained payload text", file=sys.stderr)
            return 4
        pairs = {(item["action"], item["http_status"], item["fault_code"]) for item in summary["pairs"]}
        if ("GetTransportInfo", 200, None) not in pairs or ("StatusProbe", 500, 401) not in pairs:
            print(f"missing correlated actions: {sorted(pairs)!r}", file=sys.stderr)
            return 4
        by_action = {item["action"]: item for item in summary["pairs"]}
        info = by_action.get("GetTransportInfo") or {}
        actions = by_action.get("GetCurrentTransportActions") or {}
        play = by_action.get("Play") or {}
        if info.get("transport_state") != "STOPPED" or info.get("current_speed") != 1:
            print("transport state or current speed missing", file=sys.stderr)
            return 4
        if actions.get("current_actions") != ["Play", "Pause", "Stop"] or "VendorOnly" in blob:
            print("current action names were not allowlisted", file=sys.stderr)
            return 4
        if play.get("requested_speed") != 2 or "424242" in blob:
            print("requested speed missing or an id was retained", file=sys.stderr)
            return 4
        position = by_action.get("GetPositionInfo") or {}
        if position.get("position_s") != 12 or "0:00:12" in blob:
            print("numeric position missing or the clock text was retained", file=sys.stderr)
            return 4
        if summary.get("stopped") != "stop-file" or summary.get("duration_s") != 150:
            print("early stop under the 150s cap was not recorded", file=sys.stderr)
            return 4
        invocation = summary.get("invocation")
        if not isinstance(invocation, list) or "-p" not in invocation or "-w" in invocation:
            print("tshark was not invoked non-promiscuous", file=sys.stderr)
            return 4
        processes = summary.get("processes") or {}
        if processes.get("tshark_uid") in (None, 0) or processes.get("dumpcap_uid") in (None, 0):
            print("capture processes were not unprivileged", file=sys.stderr)
            return 4
        if processes.get("promiscuous") is True:
            print("interface was promiscuous", file=sys.stderr)
            return 4
        if ready.exists():
            print("ready file was left behind", file=sys.stderr)
            return 4
        print("external-script " + " ".join(command))
        print("tshark " + " ".join(str(part) for part in invocation))
        print(
            f"uid tshark={processes['tshark_uid']} dumpcap={processes['dumpcap_uid']} "
            f"stopped={summary['stopped']} wall_s={elapsed:.2f} pairs={len(summary['pairs'])}"
        )
        return 0
    finally:
        server.shutdown()
        thread.join(timeout=2)
        server.server_close()
        if process.poll() is None:
            process.kill()


def _exchange(port: int) -> None:
    import http.client

    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        bodies = {
            "GetTransportInfo": "<InstanceID>0</InstanceID>",
            "GetCurrentTransportActions": "<InstanceID>0</InstanceID>",
            "GetPositionInfo": "<InstanceID>0</InstanceID>",
            "Play": "<InstanceID>424242</InstanceID><Speed>2</Speed>",
            "StatusProbe": "<InstanceID>0</InstanceID>",
        }
        for action, inner in bodies.items():
            body = _soap(f'<u:{action} xmlns:u="{AV}">{inner}</u:{action}>')
            connection.request(
                "POST",
                "/avtransport/control",
                body=body,
                headers={
                    "Content-Type": 'text/xml; charset="utf-8"',
                    "SOAPAction": f'"{AV}#{action}"',
                    "Connection": "keep-alive",
                },
            )
            response = connection.getresponse()
            response.read()
    finally:
        connection.close()
