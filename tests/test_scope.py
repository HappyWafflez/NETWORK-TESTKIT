"""Endpoint and capture-command limits."""

from __future__ import annotations

import unittest

from network_testkit.capture import tshark_args
from network_testkit.scope import Scope, ScopeError, control_port, duration_seconds, local_unicast, resolve, route_to


class ScopeTests(unittest.TestCase):
    def test_duration_cap(self) -> None:
        self.assertEqual(duration_seconds(150), 150)
        self.assertEqual(duration_seconds(1), 1)
        with self.assertRaises(ScopeError):
            duration_seconds(151)
        with self.assertRaises(ScopeError):
            duration_seconds(0)

    def test_one_local_address(self) -> None:
        self.assertEqual(local_unicast("192.168.0.20"), "192.168.0.20")
        self.assertEqual(local_unicast("127.0.0.1"), "127.0.0.1")
        for refused in ("8.8.8.8", "192.0.2.10", "0.0.0.0", "renderer.example", ""):
            with self.assertRaises(ScopeError):
                local_unicast(refused)
        with self.assertRaises(ScopeError):
            control_port(0)

    def test_loopback_route_is_one_interface(self) -> None:
        interface, source = route_to("127.0.0.1")
        self.assertEqual(interface, "lo")
        self.assertEqual(source, "127.0.0.1")
        scope = resolve("127.0.0.1", 9, 150)
        self.assertEqual(scope.bpf, "host 127.0.0.1 and host 127.0.0.1 and tcp port 9")
        self.assertNotIn("any", scope.bpf)

    def test_tshark_is_nonpromiscuous_and_writes_nothing(self) -> None:
        scope = Scope(
            renderer="192.168.0.20",
            local="192.168.0.10",
            port=8200,
            interface="eth0",
            duration_s=150,
            bpf="host 192.168.0.10 and host 192.168.0.20 and tcp port 8200",
        )
        args = tshark_args(scope)
        self.assertIn("-p", args)
        self.assertNotIn("-w", args)
        self.assertNotIn("-I", args)
        self.assertNotIn("sudo", args)
        self.assertEqual(args[0], "/usr/bin/tshark")
        wide = Scope(
            renderer="192.168.0.20",
            local="192.168.0.10",
            port=8200,
            interface="any",
            duration_s=150,
            bpf=scope.bpf,
        )
        with self.assertRaises(Exception):
            tshark_args(wide)


if __name__ == "__main__":
    unittest.main()
