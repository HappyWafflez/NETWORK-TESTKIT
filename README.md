# NETWORK-TESTKIT

Capture a short, sanitized record of UPnP AVTransport actions between this host and one renderer control endpoint.

The tool keeps action names, HTTP status codes, UPnP error codes, and timings. It does not write packet captures, message bodies, URIs, or credentials.

## Prerequisites

- Python 3.11 or newer. The standard library is enough; do not install a virtualenv for this tool.
- The distro `tshark` package from your existing OS repositories, installed with recommendations off so the Wireshark GUI is not pulled in.
- `dumpcap` from that package, with file capabilities `cap_net_raw` and `cap_net_admin`, owned by `root:wireshark`, and not executable by everyone. On Debian, the package question “Should non-superusers be able to capture packets?” selects this layout. The capability fallback inside the package is a setuid `dumpcap`; this tool refuses that fallback.
- `tshark` itself must be the normal `/usr/bin/tshark` binary: no setuid bit and no file capabilities.
- Do not add your user to the `wireshark` group, and do not allow `tshark` itself in sudoers. When `dumpcap` is executable only by that group, install the root-owned guard and allow only that program:

```sudoers
USER ALL=(USER:wireshark) NOPASSWD: /usr/local/sbin/network-testkit-tshark
```

Copy `src/network_testkit/tshark_guard.py` to `/usr/local/lib/network-testkit/tshark_guard.py` and `deploy/network-testkit-tshark` to `/usr/local/sbin/network-testkit-tshark`. Both files and their directories must be owned by root and not writable by the capture user. The guard accepts one non-promiscuous `tshark` command for one local endpoint, for 1 to 150 seconds, and refuses a writer, monitor mode, and `any`. The process stays your user. It is not root. Delete the sudoers file to revoke it. This tool does not edit sudoers, group membership, or file capabilities.

Check the layout before a capture:

```sh
PYTHONPATH=src python3 -m network_testkit prereq
```

## Quickstart

```sh
git clone https://github.com/HappyWafflez/NETWORK-TESTKIT.git
cd NETWORK-TESTKIT
PYTHONPATH=src python3 -m unittest discover -s tests
PYTHONPATH=src python3 -m network_testkit smoke --out /tmp/network-testkit-smoke
```

The smoke test talks only to a loopback listener. It sends `GetTransportInfo` and one rejected action, then stops the capture. It does not play media.

Offline tests use the fixtures in `tests/fixtures/` and do not need `tshark`.

## Script lifecycle

Run the capture in the background as your normal user. The hard limit is 150 seconds. Create the stop file when the script is finished; the capture then exits before the limit.

```sh
OUT=/tmp/network-testkit-out
mkdir -p "$OUT"
rm -f "$OUT/stop"
PYTHONPATH=src python3 -m network_testkit capture \
  --renderer 192.168.0.20 \
  --port 8200 \
  --duration 150 \
  --ready-file "$OUT/ready.json" \
  --stop-file "$OUT/stop" \
  --out "$OUT"
```

`192.168.0.20` and port `8200` are placeholders. Use the one control address and TCP port you intend to test.

1. Start `capture`. The stop file must not already exist.
2. Wait until `ready.json` exists. Capture is active only after that file appears.
3. Send AVTransport traffic only to that address and port.
4. Create the stop file (`: > "$OUT/stop"`). `SIGINT` or `SIGTERM` also stops the capture.
5. Wait for the process to exit.
6. Read `$OUT/timeline.jsonl` and `$OUT/summary.json`. The ready file is removed on every exit.

Print the same commands without capturing:

```sh
PYTHONPATH=src python3 -m network_testkit invocation \
  --renderer 192.168.0.20 --port 8200 --duration 150 \
  --ready-file "$OUT/ready.json" --stop-file "$OUT/stop" --out "$OUT"
```

## Sample output

Times below are illustrative. A row always has the action, direction, stream, and time. A response also has the HTTP status, UPnP error code, and round-trip time. Transport state, integer speed, and known action names are added only when the XML contains them. A `GetPositionInfo` response may add `position_s`.

```json
{"action":"GetTransportInfo","direction":"request","elapsed_ms":0,"stream":0,"ts":"2026-01-01T00:00:00.000+00:00"}
{"action":"GetTransportInfo","current_speed":1,"direction":"response","elapsed_ms":12,"fault_code":null,"http_status":200,"rtt_ms":12,"stream":0,"transport_state":"STOPPED","ts":"2026-01-01T00:00:00.012+00:00"}
{"action":"StatusProbe","direction":"request","elapsed_ms":20,"stream":0,"ts":"2026-01-01T00:00:00.020+00:00"}
{"action":"StatusProbe","direction":"response","elapsed_ms":28,"fault_code":401,"http_status":500,"rtt_ms":8,"stream":0,"ts":"2026-01-01T00:00:00.028+00:00"}
{"action":"GetPositionInfo","direction":"response","elapsed_ms":40,"fault_code":null,"http_status":200,"position_s":90,"rtt_ms":4,"stream":0,"ts":"2026-01-01T00:00:00.040+00:00"}
```

The summary pairs each request with the response on the same TCP stream and repeats the action, HTTP status, error code, and round-trip time. It also records the capture window, the single endpoint, and whether the interface stayed out of promiscuous mode.

## Limits

- One unicast address in loopback, link-local, or private space, and one TCP port. Public addresses, hostnames, and a second endpoint are refused.
- The interface is the one route to that address. `any` is refused. Capture is non-promiscuous (`tshark -p`).
- Duration is 1 to 150 seconds. The stop file ends the capture sooner.
- The capture filter is `host <local> and host <renderer> and tcp port <port>`.
- No packet-capture file is written. TCP payloads are reassembled in memory, reduced to the fields above, and discarded.
- Bodies, headers other than the AVTransport action name and status line, URIs, credentials, and identifiers are not recorded.
- Optional fields are an allowlisted transport state (`STOPPED`, `PLAYING`, `TRANSITIONING`, `PAUSED_PLAYBACK`, `PAUSED_RECORDING`, `RECORDING`, `NO_MEDIA_PRESENT`), an integer speed from -8 to 8 (`current_speed` or `requested_speed`), and known AVTransport action names in `current_actions`. Prefixes and `val` or `value` attributes are read. The XML is discarded.
- `position_s` is added only to a `GetPositionInfo` response. It is seconds from `RelTime`: a whole number, or a fraction to milliseconds, from 0 through 24 hours. The clock text is not kept.
- A response that is split across TCP segments is joined before it is parsed. Actions on one kept-alive connection stay in order. Malformed XML keeps the HTTP status and drops the extra fields.
- Traffic for any service other than AVTransport is counted as dropped and is not named in the output.

## Permissions

The capture process is your user id. Root is refused. A world-executable `dumpcap`, a setuid `dumpcap`, or file capabilities on `tshark` are refused. The tool does not change ownership, modes, capabilities, group membership, or sudoers. Revoke the per-run path by deleting `/etc/sudoers.d/network-testkit`, `/usr/local/sbin/network-testkit-tshark`, and `/usr/local/lib/network-testkit`.

Exit codes: `0` finished, `2` bad arguments or a stale stop file, `3` privilege or `tshark` missing, `4` capture did not arm or did not stop cleanly, `5` the endpoint is outside the limits above.

## Layout

Keep this checkout in its own directory. Upgrade or install only the `tshark` package and the libraries that package requires. Do not run a full system upgrade as part of installing it.
