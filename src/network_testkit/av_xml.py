"""Read a few allowlisted AVTransport values from a SOAP body.

The body is parsed as XML and then discarded. Namespace prefixes and
``val`` or ``value`` attributes are accepted. Anything else is ignored.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET

TRANSPORT_STATES = frozenset(
    {
        "STOPPED",
        "PLAYING",
        "TRANSITIONING",
        "PAUSED_PLAYBACK",
        "PAUSED_RECORDING",
        "RECORDING",
        "NO_MEDIA_PRESENT",
    }
)
ACTION_NAMES = frozenset(
    {
        "SetAVTransportURI",
        "SetNextAVTransportURI",
        "GetMediaInfo",
        "GetTransportInfo",
        "GetPositionInfo",
        "GetDeviceCapabilities",
        "GetTransportSettings",
        "Stop",
        "Play",
        "Pause",
        "Record",
        "Seek",
        "Next",
        "Previous",
        "SetPlayMode",
        "SetRecordQualityMode",
        "GetCurrentTransportActions",
    }
)
_SPEED = re.compile(r"-?\d+")
_CLOCK = re.compile(r"(\d{1,2}):([0-5]\d):([0-5]\d)(?:\.(\d{1,3}))?")
_VALUE_ATTR = frozenset({"val", "value"})


def _local(tag: str) -> str:
    if tag.startswith("{"):
        return tag.rsplit("}", 1)[-1]
    return tag


def _speed(text: str) -> int | None:
    if not _SPEED.fullmatch(text):
        return None
    value = int(text)
    if value < -8 or value > 8:
        return None
    return value


def _texts(element: ET.Element) -> list[str]:
    found = [(element.text or "").strip()]
    for name, value in element.attrib.items():
        if _local(name) in _VALUE_ATTR:
            found.append(value.strip())
    return [item for item in found if item]


def _root(body: bytes) -> ET.Element | None:
    if b"<!doctype" in body.lower() or b"<!entity" in body.lower():
        return None
    try:
        return ET.fromstring(body)
    except ET.ParseError:
        return None


def _clock(text: str) -> int | float | None:
    match = _CLOCK.fullmatch(text)
    if not match:
        return None
    hours = int(match.group(1))
    if hours > 23:
        return None
    minutes = int(match.group(2))
    seconds = int(match.group(3))
    frac = match.group(4)
    millis = int(frac.ljust(3, "0")) if frac else 0
    total = ((hours * 60 + minutes) * 60 + seconds) * 1000 + millis
    if millis == 0:
        return total // 1000
    return total / 1000


def rel_position(body: bytes) -> int | float | None:
    """Seconds from the first RelTime element, or None when it is not a clock."""
    root = _root(body)
    if root is None:
        return None
    for element in root.iter():
        if _local(element.tag) != "RelTime":
            continue
        for text in _texts(element):
            position = _clock(text)
            if position is not None:
                return position
        return None
    return None


def fault_code(body: bytes) -> int | None:
    root = _root(body)
    if root is None:
        return None
    for element in root.iter():
        if _local(element.tag) != "errorCode":
            continue
        for text in _texts(element):
            if text.isdigit() and len(text) <= 4:
                return int(text)
    return None


def allowlisted(body: bytes) -> dict[str, object]:
    """Return transport state, speeds, and known action names, when present."""
    root = _root(body)
    if root is None:
        return {}
    found: dict[str, object] = {}
    actions: list[str] = []
    for element in root.iter():
        name = _local(element.tag)
        texts = _texts(element)
        if name in {"CurrentTransportState", "TransportState"} and "transport_state" not in found:
            for text in texts:
                if text in TRANSPORT_STATES:
                    found["transport_state"] = text
                    break
        elif name in {"CurrentSpeed", "TransportPlaySpeed"} and "current_speed" not in found:
            for text in texts:
                speed = _speed(text)
                if speed is not None:
                    found["current_speed"] = speed
                    break
        elif name == "Speed" and "requested_speed" not in found:
            for text in texts:
                speed = _speed(text)
                if speed is not None:
                    found["requested_speed"] = speed
                    break
        elif name in {"Actions", "CurrentTransportActions"}:
            for text in texts:
                for token in text.split(","):
                    action = token.strip()
                    if action in ACTION_NAMES and action not in actions:
                        actions.append(action)
    if actions:
        found["current_actions"] = actions
    return found
