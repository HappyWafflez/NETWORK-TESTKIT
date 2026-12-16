"""Build synthetic AVTransport TCP segments for offline fixtures."""

from __future__ import annotations

import json
from pathlib import Path

RENDERER = "192.168.0.20"
LOCAL = "192.168.0.10"
PORT = 8200
AV = "urn:schemas-upnp-org:service:AVTransport:1"
TOKEN = "example-token"
URI = "http://192.0.2.10/example-clip.mp4"
DESCRIPTION = "example-fault-text"


def response(status: int, reason: str, body: bytes) -> bytes:
    head = (
        f"HTTP/1.1 {status} {reason}\r\n"
        'Content-Type: text/xml; charset="utf-8"\r\n'
        f"Content-Length: {len(body)}\r\n"
        "Connection: keep-alive\r\n"
        "\r\n"
    )
    return head.encode() + body


def request(service: str, action: str, body: bytes = b"", extra: bytes = b"") -> bytes:
    head = (
        "POST /control HTTP/1.1\r\n"
        f"Host: {RENDERER}:{PORT}\r\n"
        'Content-Type: text/xml; charset="utf-8"\r\n'
        f'SOAPAction: "{service}#{action}"\r\n'
        f"Content-Length: {len(body)}\r\n"
        "Connection: keep-alive\r\n"
    ).encode()
    return head + extra + b"\r\n" + body


def envelope(inner: str) -> bytes:
    return (
        '<?xml version="1.0"?>'
        '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/">'
        f"<s:Body>{inner}</s:Body></s:Envelope>"
    ).encode()


def segment(ts: float, seq: int, src: str, dst: str, sport: int, dport: int, payload: bytes, stream: int = 0) -> dict[str, object]:
    return {
        "ts": ts,
        "stream": stream,
        "seq": seq,
        "src": src,
        "dst": dst,
        "sport": sport,
        "dport": dport,
        "payload_hex": payload.hex(),
    }


def multi_action_fixture() -> dict[str, object]:
    info_req = request(AV, "GetTransportInfo", envelope("<InstanceID>0</InstanceID>"))
    info_resp = response(
        200,
        "OK",
        envelope("<CurrentTransportState>STOPPED</CurrentTransportState>"),
    )
    media_body = envelope(f"<CurrentURI>{URI}</CurrentURI>")
    media_req = request(AV, "GetMediaInfo", media_body, extra=f"Authorization: Bearer {TOKEN}\r\n".encode())
    fault = response(
        500,
        "Internal Server Error",
        envelope(
            "<s:Fault><faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring>"
            '<detail><UPnPError xmlns="urn:schemas-upnp-org:control-1-0">'
            f"<errorCode>701</errorCode><errorDescription>{DESCRIPTION}</errorDescription>"
            "</UPnPError></detail></s:Fault>"
        ),
    )
    cut = fault.find(b"<errorCode>") + len(b"<errorCode>")
    client = 1000
    server = 5000
    segments = [
        segment(1.000, client, LOCAL, RENDERER, 40000, PORT, info_req),
        segment(1.025, server, RENDERER, LOCAL, PORT, 40000, info_resp),
        segment(1.100, client + len(info_req), LOCAL, RENDERER, 40000, PORT, media_req),
        segment(1.400, server + len(info_resp) + cut, RENDERER, LOCAL, PORT, 40000, fault[cut:]),
        segment(1.200, server + len(info_resp), RENDERER, LOCAL, PORT, 40000, fault[:cut]),
    ]
    return {
        "local": LOCAL,
        "renderer": RENDERER,
        "port": PORT,
        "segments": segments,
        "expect": {
            "pairs": [
                {"action": "GetTransportInfo", "http_status": 200, "fault_code": None, "rtt_ms": 25},
                {"action": "GetMediaInfo", "http_status": 500, "fault_code": 701, "rtt_ms": 300},
            ],
            "absent": [TOKEN, URI, DESCRIPTION, "Authorization", "CurrentURI"],
        },
    }


def other_service_fixture() -> dict[str, object]:
    body = envelope("<DesiredVolume>example-volume</DesiredVolume>")
    req = request("urn:schemas-upnp-org:service:RenderingControl:1", "SetVolume", body)
    resp = response(200, "OK", envelope("<unused>example-volume</unused>"))
    return {
        "local": LOCAL,
        "renderer": RENDERER,
        "port": PORT,
        "segments": [
            segment(2.0, 1000, LOCAL, RENDERER, 40001, PORT, req),
            segment(2.02, 5000, RENDERER, LOCAL, PORT, 40001, resp),
        ],
        "expect": {
            "pairs": [],
            "dropped_non_av": 1,
            "absent": ["SetVolume", "example-volume", "RenderingControl"],
        },
    }


def write_fixtures(directory: Path) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "segmented-multi-action.json").write_text(
        json.dumps(multi_action_fixture(), indent=2) + "\n"
    )
    (directory / "other-service.json").write_text(json.dumps(other_service_fixture(), indent=2) + "\n")
