# Authenticated IoT Telemetry over Emulated Wi-Fi

**Radio Systems Security · Lab Capstone · Option 3**
Authors: Iulia Rosca, Bogdan Enache

The baseline telemetry gateway from the course lab identifies a sensor by the `device` field inside each UDP/JSON
message, so any station on the WLAN can impersonate a sensor, alter a reading or replay an old one.
This project adds **per-device HMAC-SHA256 message authentication with freshness and replay protection**,
tests it against a set of attack vectors, and measures what the protection costs. Everything runs on an
emulated 802.11 network built with Mininet-WiFi.

## Key results

Measured in run `evidence/run_20261217T193044Z` on Iulia Rosca's machine (the demo video uses a separate run on
Bogdan Enache's machine; see [Evidence of a run](#evidence-of-a-run)). Every value can be traced to a file in that folder.

| Result | Value | Source |
|---|---|---|
| Attack vectors handled correctly | **12 / 12 PASS** | `test_vectors_output.txt` |
| Forged / altered / replayed / stale messages accepted | **0 of 9** | `rejections.jsonl` |
| Valid authenticated messages accepted | 600/600 (overhead), 23/23 (vectors), 13/13 (reboot, counter kept) | `overhead_hmac.jsonl`, `vectors_gateway.jsonl`, `reboot_gateway.jsonl` |
| Message size | 79 → 154 B UDP payload (**+75 B**) | `overhead_*.jsonl`, `overhead_*_rep*.pcap` |
| Gateway processing, median | 40.9 → 93.8 µs (+52.9 µs) | `overhead_*.jsonl` |
| End-to-end latency, median | 1.327 → 1.448 ms (+0.12 ms) | `overhead_*.jsonl` |
| Key provisioning, 100 sensors | 0.097 s, 8 303 B gateway table | `provision_fleet100.txt` |

The full report is in `report/RSS_Capstone_Opt3_Rosca_Enache_Report.pdf`.

## Design

```
tag = HMAC-SHA256( K_device , "v1\n" + JSON{device, seq, sent_at, temp_c} )
      sorted keys, compact separators, 64 hex chars

K_device = HMAC-SHA256( master_secret , "rss-iot-key-v1|" + device )
```

For every datagram, the gateway (`scripts/iot_gateway_hmac.py`) checks, in this order:

1. **Field types** are valid.
2. **The device is enrolled**, otherwise `unknown_device`.
3. **A tag is present and well-formed**, otherwise `missing_tag` or `bad_tag_format`.
4. **The tag is correct**, compared with `hmac.compare_digest` in constant time; otherwise `bad_tag`.
5. **The timestamp is fresh:** `now − 30 s ≤ sent_at ≤ now + 2 s`; otherwise `stale_timestamp` or `future_timestamp`.
6. **The sequence number is new:** `seq > last accepted seq` for that device; otherwise `replay_or_old_seq`.

Freshness and sequence numbers are checked only after the tag is verified. The per-device counter is updated only
after all checks pass, so forged messages cannot move it. The gateway can save this counter to disk (`--state`),
so a restart does not reopen the replay window. The sender (`scripts/iot_sender_hmac.py`) can save its own
counter with a write-ahead (`--seq-state`), so a reboot does not reuse sequence numbers.

## Repository layout

```
topology_opt3.py            Mininet-WiFi topology + automated measurement run
analyze.py                  builds results.md, results.json and plots from a run
cleanup.sh                  tears the lab down and records a clean-up proof
scripts/
  iot_sender_hmac.py        sensor: HMAC tag, persistent sequence counter
  iot_gateway_hmac.py       gateway: verification, freshness, replay protection, rejection log
  provision_keys.py         per-device key derivation (files written with mode 600)
  test_vectors.py           12 attack/valid vectors with PASS/FAIL against the gateway log
  bench_verify.py           per-message gateway cost without the network
  draw_topology.py          topology figure
original/                   unmodified course files used as templates
diffs/                      unified diffs of each modified file against its original
evidence/run_<UTC>/         logs, captures and results of the measurement run
report/                     final report and figures
```

## Topology

| Node | Address | Role |
|---|---|---|
| ap1 | BSSID 02:00:00:00:03:00 | Open vSwitch access point, SSID `RSS-CAP-IOT`, channel 1, standalone |
| sta1 | 10.0.0.1 | sensor-A |
| sta2 | 10.0.0.2 | gateway, UDP 56830, capture point |
| sta3 | 10.0.0.3 | sensor-B; also sends the attack vectors |

## Requirements

- Ubuntu 24.04 (tested on 24.04.5, kernel 7.0.0-44)
- Mininet-WiFi from source in `/opt/mininet-wifi`, with a Python venv in `~/mininet-wifi-venv` (mininet 2.3.1b4, matplotlib)
- Open vSwitch, hostapd, iw, tcpdump
- The course's Session 4 lab installed in `/opt/rss-session4`. Its `scripts/wlan_health.py` performs the WLAN start-up check.
- Python 3.12 standard library only for the sender, gateway and tests

## Reproducing the results

Run these steps in order, from the repository root:

```bash
# 1. prerequisites
# Note: POX is not installed due to VM setup issues, so we use the Session 4 standalone topology (no controller required).
sudo systemctl start openvswitch-switch
sudo mn -c

# 2. lab keys for the two sensors (no sudo)
python3 scripts/provision_keys.py --out keys/lab sensor-A sensor-B

# 3. full measurement run: starts the WLAN, runs all phases, stops the WLAN (~2 min)
sudo env PYTHONPATH=/opt/mininet-wifi "$HOME/mininet-wifi-venv/bin/python" "$PWD/topology_opt3.py" --run

# 4. clean-up and clean-up proof
sudo bash cleanup.sh

# 5. tables and plots (no sudo)
~/mininet-wifi-venv/bin/python analyze.py
```

Step 3 must print `WLAN CHECK: OK` and ends with `EVIDENCE IN evidence/run_<UTC>`. The run has three phases:

| Phase | Content |
|---|---|
| Overhead | 3 repetitions × {plain, HMAC} × 2 sensors × 100 messages at 50 ms intervals, captured with tcpdump on `sta2-wlan0` |
| Test vectors | valid traffic from both sensors, then 12 vectors from sta3 |
| Reboot | sensor reboot with and without a saved counter, then a gateway restart with saved state |

## Evidence of a run

> **Where the data comes from.** The report and every number in it come from the run in
> `evidence/run_20261217T193044Z`, made on Iulia Rosca's machine. The demo video shows an independent run
> of the same code on Bogdan Enache's machine, so its figures (timings, latencies, timestamps) can differ
> slightly from the report while the functional results (test vectors, rejections, reboot behaviour) are the same.

| File | Content |
|---|---|
| `commands_utc.log` | every command executed, with UTC timestamp and station |
| `versions.txt` | OS, kernel, Python, hostapd, OVS, iw, tcpdump, Mininet-WiFi |
| `ping.txt`, `wlan_link.txt` | connectivity and association of all stations |
| `overhead_{plain,hmac}.jsonl`, `overhead_*_rep*.pcap` | per-message size, gateway time and latency; frame captures |
| `vectors_gateway.jsonl`, `rejections.jsonl`, `test_vectors_output.txt` | test-vector run and rejection log |
| `reboot_gateway.jsonl`, `reboot_state.json` | reboot and restart behaviour |
| `bench_verify.json`, `provision_fleet100.txt` | isolated gateway cost; 100-sensor provisioning |
| `results.md`, `results.json`, `fig_*.png` | output of `analyze.py` |

## Limitations

- **No confidentiality.** HMAC authenticates the readings but does not hide them, so readings travel in clear text on open Wi-Fi.
- **Shared clock.** All emulated stations share one clock. Real sensors need synchronised time for the freshness window.
- **Strict ordering.** The sequence check rejects reordered datagrams. A sliding replay window would tolerate reordering.
- **Compromised sensors.** A compromised enrolled sensor can still send false readings that authenticate correctly.
- **One emulated host.** Timings come from one run on a single emulated host, not from real radios or microcontrollers.

## Security note

The `keys/` directory is excluded from this repository. The keys and the master secret are lab-only values;
generate new ones with `scripts/provision_keys.py`. All traffic stays inside the emulated `10.0.0.0/8` network.

## References

- RFC 2104, *HMAC: Keyed-Hashing for Message Authentication*
- RFC 9846, *The TLS Protocol Version 1.3*
- Python documentation: `hmac`, `hashlib`
- Mininet-WiFi: https://github.com/intrig-unicamp/mininet-wifi
