"""Reassemble one TCP stream in memory and keep only AVTransport outcomes."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone

from network_testkit.av_xml import allowlisted, fault_code, rel_position

MAX_SEGMENT = 16 * 1024
MAX_FLOW = 64 * 1024
MAX_MESSAGES = 64

_AV_ACTION = re.compile(
    rb'^"?urn:schemas-upnp-org:service:AVTransport:\d+#([A-Za-z][A-Za-z0-9]{0,63})"?$',
    re.I,
)
_HEX = re.compile(r"[0-9a-fA-F]+")

REQUEST_KEYS = ("ts", "elapsed_ms", "stream", "direction", "action")
RESPONSE_KEYS = REQUEST_KEYS + ("http_status", "fault_code", "rtt_ms")
OPTIONAL_KEYS = (
    "transport_state",
    "current_speed",
    "requested_speed",
    "current_actions",
    "position_s",
)


def _pair(request: dict[str, object], response: dict[str, object]) -> dict[str, object]:
    pair: dict[str, object] = {
        "stream": response["stream"],
        "action": response["action"],
        "http_status": response["http_status"],
        "fault_code": response["fault_code"],
        "rtt_ms": response["rtt_ms"],
        "request_elapsed_ms": int(response["elapsed_ms"]) - int(response["rtt_ms"]),  # type: ignore[arg-type]
    }
    if "requested_speed" in request:
        pair["requested_speed"] = request["requested_speed"]
    for key in ("transport_state", "current_speed", "current_actions", "position_s"):
        if key in response:
            pair[key] = response[key]
    return pair


class SanitizeError(ValueError):
    pass


@dataclass(frozen=True)
class Segment:
    ts: float
    stream: int
    seq: int
    src: str
    dst: str
    sport: int
    dport: int
    payload: bytes


@dataclass
class _Stats:
    dropped_non_av: int = 0
    truncated: int = 0
    oversize: int = 0
    unmatched_requests: int = 0


def parse_tshark_line(line: str) -> Segment | None:
    parts = line.rstrip("\r\n").split("\t")
    if len(parts) < 10:
        return None
    ts_s, stream_s, seq_s, ip_src, ip_dst, v6_src, v6_dst, sport_s, dport_s, payload = parts[:10]
    src = ip_src or v6_src
    dst = ip_dst or v6_dst
    if not src or not dst or not payload:
        return None
    raw = payload.replace(":", "").replace(" ", "")
    if not _HEX.fullmatch(raw) or len(raw) % 2:
        return None
    data = bytes.fromhex(raw)
    if len(data) > MAX_SEGMENT:
        return None
    try:
        return Segment(
            ts=float(ts_s),
            stream=int(stream_s),
            seq=int(seq_s),
            src=src,
            dst=dst,
            sport=int(sport_s),
            dport=int(dport_s),
            payload=data,
        )
    except ValueError:
        return None


def _on_endpoint(seg: Segment, local: str, renderer: str, port: int) -> str | None:
    ends = {seg.src, seg.dst}
    if local != renderer and (local not in ends or renderer not in ends):
        return None
    if local == renderer and (seg.src != renderer or seg.dst != renderer):
        return None
    if seg.dst == renderer and seg.dport == port:
        return "request"
    if seg.src == renderer and seg.sport == port:
        return "response"
    return None


def _merge(chunks: list[tuple[int, bytes, float]]) -> tuple[bytes, list[tuple[int, int, float]]] | None:
    if not chunks:
        return b"", []
    blob: dict[int, int] = {}
    stamps: dict[int, float] = {}
    for seq, data, ts in chunks:
        if len(data) > MAX_SEGMENT:
            return None
        for offset, byte in enumerate(data):
            pos = seq + offset
            previous = blob.get(pos)
            if previous is not None and previous != byte:
                return None
            blob[pos] = byte
            stamps[pos] = ts
            if len(blob) > MAX_FLOW:
                return None
    start = min(blob)
    out = bytearray()
    cover: list[tuple[int, int, float]] = []
    run_at = 0
    current = stamps[start]
    pos = start
    while pos in blob:
        stamp = stamps[pos]
        if stamp != current:
            cover.append((run_at, len(out), current))
            run_at = len(out)
            current = stamp
        out.append(blob[pos])
        pos += 1
    cover.append((run_at, len(out), current))
    return bytes(out), cover


def _stamp_at(cover: list[tuple[int, int, float]], index: int) -> float:
    for start, end, ts in cover:
        if start <= index < end or (index == end and index == start):
            return ts
    return cover[-1][2] if cover else 0.0


def _headers(block: bytes) -> dict[bytes, bytes]:
    found: dict[bytes, bytes] = {}
    for line in block.split(b"\r\n")[1:]:
        if b":" not in line:
            continue
        name, value = line.split(b":", 1)
        found[name.strip().lower()] = value.strip()
    return found


def _action_name(headers: dict[bytes, bytes]) -> str | None:
    match = _AV_ACTION.fullmatch(headers.get(b"soapaction", b""))
    if not match:
        return None
    return match.group(1).decode("ascii")


@dataclass
class _Observed:
    ts: float
    action: str | None
    status: int | None
    fault: int | None
    fields: dict[str, object] = field(default_factory=dict)
    position_s: int | float | None = None


def _messages(
    payload: bytes,
    cover: list[tuple[int, int, float]],
) -> tuple[list[_Observed], bool]:
    """Return parsed messages and whether the tail was truncated."""
    out: list[_Observed] = []
    cursor = 0
    while cursor < len(payload) and len(out) < MAX_MESSAGES:
        mark = payload.find(b"\r\n\r\n", cursor)
        if mark < 0:
            return out, cursor < len(payload)
        header = payload[cursor:mark]
        headers = _headers(header)
        start = header.split(b"\r\n", 1)[0]
        try:
            length = int(headers.get(b"content-length", b"0"))
        except ValueError:
            return out, True
        if length < 0 or length > MAX_SEGMENT:
            return out, True
        body_at = mark + 4
        body_end = body_at + length
        if body_end > len(payload):
            return out, True
        body = payload[body_at:body_end]
        fields = allowlisted(body)
        if start.startswith(b"HTTP/"):
            parts = start.split()
            status = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else None
            item = _Observed(
                _stamp_at(cover, body_end - 1),
                None,
                status,
                fault_code(body),
                fields,
                rel_position(body),
            )
        elif start.startswith((b"POST ", b"GET ", b"HEAD ", b"M-POST ")):
            item = _Observed(
                _stamp_at(cover, max(cursor, body_end - 1)),
                _action_name(headers),
                None,
                None,
                fields,
            )
        else:
            return out, True
        out.append(item)
        del body
        cursor = body_end
    return out, False


def evidence(
    segments: list[Segment],
    *,
    local: str,
    renderer: str,
    port: int,
) -> tuple[list[dict[str, object]], dict[str, object]]:
    stats = _Stats()
    grouped: dict[tuple[int, str], list[tuple[int, bytes, float]]] = {}
    for seg in segments:
        if len(seg.payload) > MAX_SEGMENT:
            stats.oversize += 1
            continue
        direction = _on_endpoint(seg, local, renderer, port)
        if direction is None:
            continue
        grouped.setdefault((seg.stream, direction), []).append((seg.seq, seg.payload, seg.ts))

    parsed: list[tuple[int, str, _Observed]] = []
    for (stream, direction), chunks in grouped.items():
        merged = _merge(chunks)
        if merged is None:
            stats.oversize += 1
            continue
        payload, cover = merged
        messages, truncated = _messages(payload, cover)
        if truncated:
            stats.truncated += 1
        for item in messages:
            parsed.append((stream, direction, item))
        del payload

    parsed.sort(key=lambda item: (item[0], item[2].ts, 0 if item[1] == "request" else 1))
    pending: dict[int, list[_Observed]] = {}
    rows: list[dict[str, object]] = []
    t0 = min((seg.ts for seg in segments), default=0.0)

    def elapsed(ts: float) -> int:
        return int(round((ts - t0) * 1000))

    for stream, direction, item in parsed:
        if direction == "request":
            pending.setdefault(stream, []).append(item)
            continue
        queue = pending.get(stream) or []
        if not queue:
            continue
        request = queue.pop(0)
        if not request.action:
            stats.dropped_non_av += 1
            continue
        rtt = int(round((item.ts - request.ts) * 1000))
        rows.append(
            {
                "ts": request.ts,
                "elapsed_ms": elapsed(request.ts),
                "stream": stream,
                "direction": "request",
                "action": request.action,
                **request.fields,
            }
        )
        response_row: dict[str, object] = {
            "ts": item.ts,
            "elapsed_ms": elapsed(item.ts),
            "stream": stream,
            "direction": "response",
            "action": request.action,
            "http_status": item.status,
            "fault_code": item.fault,
            "rtt_ms": rtt,
            **item.fields,
        }
        if request.action == "GetPositionInfo" and item.position_s is not None:
            response_row["position_s"] = item.position_s
        rows.append(response_row)
    for queue in pending.values():
        for item in queue:
            if item.action:
                stats.unmatched_requests += 1
            else:
                stats.dropped_non_av += 1

    def publish(row: dict[str, object]) -> dict[str, object]:
        keys = REQUEST_KEYS if row["direction"] == "request" else RESPONSE_KEYS
        published = {key: row[key] for key in keys}
        for key in OPTIONAL_KEYS:
            if key in row:
                published[key] = row[key]
        return published

    public: list[dict[str, object]] = [publish(row) for row in rows]
    summary = {
        "dropped_non_av": stats.dropped_non_av,
        "truncated": stats.truncated,
        "oversize": stats.oversize,
        "unmatched_requests": stats.unmatched_requests,
        "pairs": [_pair(request, response) for request, response in zip(public[0::2], public[1::2])],
    }
    for row in public:
        stamp = float(row["ts"])  # type: ignore[arg-type]
        row["ts"] = (
            datetime.fromtimestamp(stamp, timezone.utc).astimezone().isoformat(timespec="milliseconds")
        )
    return public, summary
