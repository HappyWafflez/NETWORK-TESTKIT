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
                {
                    "action": "GetTransportInfo",
                    "http_status": 200,
                    "fault_code": None,
                    "rtt_ms": 25,
                    "transport_state": "STOPPED",
                },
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


def transport_fixture() -> dict[str, object]:
    """Prefixed, attribute-bearing state split across TCP segments, plus a Play speed."""
    play = request(
        AV,
        "Play",
        envelope('<InstanceID xmlns:u="urn:example">424242</InstanceID><Speed>2</Speed>'),
    )
    state = (
        '<?xml version="1.0"?>'
        '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
        'xmlns:u="urn:schemas-upnp-org:service:AVTransport:1">'
        "<s:Body><u:GetTransportInfoResponse>"
        '<CurrentTransportState u:val="PLAYING"/>'
        "<CurrentSpeed>2</CurrentSpeed>"
        "<CurrentURI>http://192.0.2.10/example-clip.mp4</CurrentURI>"
        "<Actions>Play, Pause, VendorOnly, Seek</Actions>"
        "</u:GetTransportInfoResponse></s:Body></s:Envelope>"
    ).encode()
    info = response(200, "OK", state)
    cut = info.find(b"PLAYING")
    client = 1000
    server = 5000
    return {
        "local": LOCAL,
        "renderer": RENDERER,
        "port": PORT,
        "segments": [
            segment(3.0, client + 20, LOCAL, RENDERER, 40002, PORT, play[20:]),
            segment(3.0, client, LOCAL, RENDERER, 40002, PORT, play[:20]),
            segment(3.05, server + cut, RENDERER, LOCAL, PORT, 40002, info[cut:]),
            segment(3.04, server, RENDERER, LOCAL, PORT, 40002, info[:cut]),
        ],
        "expect": {
            "pair": {
                "action": "Play",
                "http_status": 200,
                "fault_code": None,
                "rtt_ms": 50,
                "requested_speed": 2,
                "transport_state": "PLAYING",
                "current_speed": 2,
                "current_actions": ["Play", "Pause", "Seek"],
            },
            "absent": ["424242", "VendorOnly", "192.0.2.10", "example-clip", "CurrentURI", "InstanceID"],
        },
    }


def malformed_fixture() -> dict[str, object]:
    junk = (
        b"<CurrentTransportState>PLAYING</CurrentTransportState>"
        b"<CurrentSpeed>2</CurrentSpeed><errorCode>701"
        b"<InstanceID>424242</InstanceID>"
        b"<CurrentURI>http://192.0.2.10/example-clip.mp4</CurrentURI>"
    )
    req = request(AV, "GetTransportInfo", envelope("<InstanceID>0</InstanceID>"))
    resp = response(500, "Internal Server Error", junk)
    return {
        "local": LOCAL,
        "renderer": RENDERER,
        "port": PORT,
        "segments": [
            segment(4.0, 1000, LOCAL, RENDERER, 40003, PORT, req),
            segment(4.2, 5000, RENDERER, LOCAL, PORT, 40003, resp[:40]),
            segment(4.3, 5000 + 40, RENDERER, LOCAL, PORT, 40003, resp[40:]),
        ],
        "expect": {
            "pair": {
                "action": "GetTransportInfo",
                "http_status": 500,
                "fault_code": None,
                "rtt_ms": 300,
            },
            "absent": ["PLAYING", "424242", "192.0.2.10", "701", "example-clip"],
        },
    }


def position_fixture() -> dict[str, object]:
    """GetPositionInfo RelTime values, including a split fractional clock."""
    bodies = [
        envelope(
            "<InstanceID>424242</InstanceID>"
            f"<TrackURI>{URI}</TrackURI>"
            "<TrackMetaData>clip-title</TrackMetaData>"
            "<AbsTime>0:10:00</AbsTime>"
            "<RelTime>0:00:00</RelTime>"
        ),
        envelope('<u:RelTime xmlns:u="urn:schemas-upnp-org:service:AVTransport:1">0:01:30</u:RelTime>'),
        envelope(
            '<u:GetPositionInfoResponse xmlns:u="urn:schemas-upnp-org:service:AVTransport:1">'
            "<TrackDuration>1:00:00</TrackDuration>"
            '<RelTime u:val="0:00:01.5"/>'
            "</u:GetPositionInfoResponse>"
        ),
        envelope('<RelTime u:val="99:99:99">NOT_IMPLEMENTED</RelTime>'),
        envelope("<Track>3</Track><TrackDuration>1:11:11</TrackDuration>"),
        envelope(
            "<CurrentTransportState>PLAYING</CurrentTransportState><RelTime>0:00:09</RelTime>"
        ),
    ]
    actions = ["GetPositionInfo"] * 5 + ["GetTransportInfo"]
    segments: list[dict[str, object]] = []
    client = 1000
    server = 8000
    clock = 20.0
    rtts: list[int] = []
    for index, (action, body) in enumerate(zip(actions, bodies)):
        req = request(AV, action, envelope("<InstanceID>0</InstanceID>"))
        segments.append(segment(clock, client, LOCAL, RENDERER, 40010, PORT, req))
        client += len(req)
        resp = response(200, "OK", body)
        marker = b"0:00:01.5"
        if index == 2 and marker in resp:
            cut = resp.find(marker) + 4
            segments.append(segment(clock + 0.02, server, RENDERER, LOCAL, PORT, 40010, resp[:cut]))
            segments.append(segment(clock + 0.05, server + cut, RENDERER, LOCAL, PORT, 40010, resp[cut:]))
            rtts.append(50)
        else:
            segments.append(segment(clock + 0.02, server, RENDERER, LOCAL, PORT, 40010, resp))
            rtts.append(20)
        server += len(resp)
        clock += 0.1
    return {
        "local": LOCAL,
        "renderer": RENDERER,
        "port": PORT,
        "segments": segments,
        "expect": {
            "actions": actions,
            "positions": [0, 90, 1.5, None, None, None],
            "rtts": rtts,
            "absent": [
                "0:00:00",
                "0:01:30",
                "0:00:01.5",
                "0:10:00",
                "1:00:00",
                "1:11:11",
                "0:00:09",
                "99:99:99",
                "NOT_IMPLEMENTED",
                "424242",
                "clip-title",
                "192.0.2.10",
                "example-clip",
                "TrackURI",
                "TrackMetaData",
            ],
        },
    }


def write_fixtures(directory: Path) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "segmented-multi-action.json").write_text(
        json.dumps(multi_action_fixture(), indent=2) + "\n"
    )
    (directory / "other-service.json").write_text(json.dumps(other_service_fixture(), indent=2) + "\n")
    (directory / "segmented-transport.json").write_text(json.dumps(transport_fixture(), indent=2) + "\n")
    (directory / "malformed-transport.json").write_text(json.dumps(malformed_fixture(), indent=2) + "\n")
    (directory / "position-reltime.json").write_text(json.dumps(position_fixture(), indent=2) + "\n")
