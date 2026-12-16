"""The capture guard accepts one bounded TShark command and nothing wider."""

from __future__ import annotations

import unittest

from network_testkit.capture import FIELDS, tshark_args
from network_testkit.scope import Scope
from network_testkit.tshark_guard import FIELDS as GUARD_FIELDS
from network_testkit.tshark_guard import GuardError, validate_args


def allow(name: str) -> bool:
    return name in {"lo", "eth0"}


def bounded() -> list[str]:
    scope = Scope(
        renderer="127.0.0.1",
        local="127.0.0.1",
        port=9,
        interface="lo",
        duration_s=150,
        bpf="host 127.0.0.1 and host 127.0.0.1 and tcp port 9",
    )
    return tshark_args(scope)


class GuardTests(unittest.TestCase):
    def test_fields_match_the_capture(self) -> None:
        self.assertEqual(GUARD_FIELDS, FIELDS)

    def test_accepts_the_tool_command(self) -> None:
        args = bounded()
        self.assertEqual(validate_args(args, iface_ok=allow), args)

    def test_accepts_private_and_link_local(self) -> None:
        for bpf in (
            "host 10.1.2.3 and host 192.168.0.20 and tcp port 8200",
            "host fe80::1 and host fe80::2 and tcp port 8200",
        ):
            args = bounded()
            args[args.index("-f") + 1] = bpf
            args[args.index("-i") + 1] = "eth0"
            self.assertEqual(validate_args(args, iface_ok=allow)[args.index("-f") + 1], bpf)

    def test_rejects_wider_commands(self) -> None:
        refused = []
        writer = bounded()
        writer.append("-w")
        refused.append(writer)
        longer = bounded()
        longer[longer.index("-a") + 1] = "duration:151"
        refused.append(longer)
        zero = bounded()
        zero[zero.index("-a") + 1] = "duration:0"
        refused.append(zero)
        any_iface = bounded()
        any_iface[any_iface.index("-i") + 1] = "any"
        refused.append(any_iface)
        public = bounded()
        public[public.index("-f") + 1] = "host 8.8.8.8 and host 1.1.1.1 and tcp port 443"
        refused.append(public)
        documentation = bounded()
        documentation[documentation.index("-f") + 1] = "host 192.0.2.10 and host 192.0.2.11 and tcp port 9"
        refused.append(documentation)
        extra = bounded()
        extra[extra.index("-f") + 1] = "host 10.0.0.1 and host 10.0.0.2 and tcp port 80 or ip"
        refused.append(extra)
        for args in refused:
            with self.assertRaises(GuardError):
                validate_args(args, iface_ok=allow)


if __name__ == "__main__":
    unittest.main()
