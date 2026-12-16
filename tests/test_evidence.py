"""Offline checks for segmented AVTransport evidence."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from network_testkit.av_xml import rel_position
from network_testkit.sanitize import Segment, evidence, parse_tshark_line
from support import envelope

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def load(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text())


def segments_of(doc: dict) -> list[Segment]:
    return [
        Segment(
            ts=float(item["ts"]),
            stream=int(item["stream"]),
            seq=int(item["seq"]),
            src=str(item["src"]),
            dst=str(item["dst"]),
            sport=int(item["sport"]),
            dport=int(item["dport"]),
            payload=bytes.fromhex(str(item["payload_hex"])),
        )
        for item in doc["segments"]
    ]


class EvidenceTests(unittest.TestCase):
    def test_segmented_responses_and_multiple_actions(self) -> None:
        doc = load("segmented-multi-action.json")
        rows, summary = evidence(
            segments_of(doc),
            local=doc["local"],
            renderer=doc["renderer"],
            port=doc["port"],
        )
        rendered = json.dumps({"rows": rows, "summary": summary})
        for secret in doc["expect"]["absent"]:
            self.assertNotIn(secret, rendered)
        self.assertEqual(summary["pairs"], [
            {**pair, "stream": 0, "request_elapsed_ms": 0 if pair["action"] == "GetTransportInfo" else 100}
            for pair in doc["expect"]["pairs"]
        ])
        self.assertEqual([row["direction"] for row in rows], ["request", "response", "request", "response"])
        self.assertEqual(summary["truncated"], 0)

    def test_segmented_transport_fields(self) -> None:
        doc = load("segmented-transport.json")
        rows, summary = evidence(
            segments_of(doc),
            local=doc["local"],
            renderer=doc["renderer"],
            port=doc["port"],
        )
        rendered = json.dumps({"rows": rows, "summary": summary})
        for secret in doc["expect"]["absent"]:
            self.assertNotIn(secret, rendered)
        pair = summary["pairs"][0]
        for key, value in doc["expect"]["pair"].items():
            self.assertEqual(pair[key], value)
        self.assertEqual(rows[0]["requested_speed"], 2)
        self.assertNotIn("transport_state", rows[0])

    def test_malformed_xml_keeps_status_only(self) -> None:
        doc = load("malformed-transport.json")
        rows, summary = evidence(
            segments_of(doc),
            local=doc["local"],
            renderer=doc["renderer"],
            port=doc["port"],
        )
        rendered = json.dumps({"rows": rows, "summary": summary})
        for secret in doc["expect"]["absent"]:
            self.assertNotIn(secret, rendered)
        pair = summary["pairs"][0]
        for key, value in doc["expect"]["pair"].items():
            self.assertEqual(pair[key], value)
        for extra in ("transport_state", "current_speed", "requested_speed", "current_actions"):
            self.assertNotIn(extra, pair)

    def test_rel_position_validation(self) -> None:
        prefixed = (
            '<u:RelTime xmlns:u="urn:schemas-upnp-org:service:AVTransport:1" '
            'u:val="0:00:01.5"/>'
        )
        self.assertEqual(rel_position(envelope("<RelTime>0:00:00</RelTime>")), 0)
        self.assertEqual(rel_position(envelope("<RelTime>0:01:30</RelTime>")), 90)
        self.assertEqual(rel_position(envelope("<RelTime>0:00:01.25</RelTime>")), 1.25)
        self.assertEqual(rel_position(envelope(prefixed)), 1.5)
        self.assertIsNone(rel_position(envelope("<RelTime>NOT_IMPLEMENTED</RelTime>")))
        self.assertIsNone(rel_position(envelope('<RelTime u:val="99:99:99">NOT_IMPLEMENTED</RelTime>')))
        self.assertIsNone(rel_position(envelope("<RelTime>0:00:01.1234</RelTime>")))
        self.assertIsNone(rel_position(envelope("<RelTime>0:60:00</RelTime>")))
        self.assertIsNone(rel_position(envelope("<RelTime>24:00:00</RelTime>")))
        self.assertIsNone(rel_position(envelope("<Track>3</Track>")))
        self.assertIsNone(rel_position(b"<RelTime>0:00:01"))

    def test_position_on_getpositioninfo_replies_only(self) -> None:
        doc = load("position-reltime.json")
        rows, summary = evidence(
            segments_of(doc),
            local=doc["local"],
            renderer=doc["renderer"],
            port=doc["port"],
        )
        rendered = json.dumps({"rows": rows, "summary": summary})
        for secret in doc["expect"]["absent"]:
            self.assertNotIn(secret, rendered)
        pairs = summary["pairs"]
        self.assertEqual([pair["action"] for pair in pairs], doc["expect"]["actions"])
        self.assertEqual([pair["rtt_ms"] for pair in pairs], doc["expect"]["rtts"])
        for pair, position in zip(pairs, doc["expect"]["positions"]):
            if position is None:
                self.assertNotIn("position_s", pair)
            else:
                self.assertEqual(pair["position_s"], position)
        self.assertEqual(pairs[-1]["transport_state"], "PLAYING")
        for row in rows:
            if row["direction"] == "request":
                self.assertNotIn("position_s", row)

    def test_other_service_is_counted_not_named(self) -> None:
        doc = load("other-service.json")
        rows, summary = evidence(
            segments_of(doc),
            local=doc["local"],
            renderer=doc["renderer"],
            port=doc["port"],
        )
        rendered = json.dumps({"rows": rows, "summary": summary})
        self.assertEqual(rows, [])
        self.assertEqual(summary["dropped_non_av"], doc["expect"]["dropped_non_av"])
        for secret in doc["expect"]["absent"]:
            self.assertNotIn(secret, rendered)

    def test_tshark_field_line(self) -> None:
        parsed = parse_tshark_line(
            "1.5\t0\t1000\t192.168.0.10\t192.168.0.20\t\t\t40000\t8200\t50:4f:53:54\n"
        )
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertEqual(parsed.payload, b"POST")
        self.assertEqual(parsed.dport, 8200)


if __name__ == "__main__":
    unittest.main()
