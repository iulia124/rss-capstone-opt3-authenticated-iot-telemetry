# Results of run_20261217T193044Z

## Table 1 - Overhead, plain vs HMAC (Task 4)

| Metric | plain | HMAC | Δ | Source file |
|---|---|---|---|---|
| Messages sent (senders) | 600 | 600 | | senders_overhead.out |
| Messages received / accepted | 600 / 600 | 600 / 600 | | overhead_{plain,hmac}.jsonl |
| UDP payload bytes / msg (median) | 79.0 | 154.0 | +75.0 | overhead_*.jsonl rx_bytes |
| Frame bytes at sta2-wlan0 (median) | 121.0 | 196.0 | +75.0 | overhead_*_rep*.pcap (600 / 600 frames) |
| Gateway parse+verify time, µs (median) | 40.865 | 93.78 | +52.915 | overhead_*.jsonl proc_us |
| Gateway parse+verify time, µs (p95) | 79.21 | 226.79 | +147.580 | overhead_*.jsonl proc_us |
| End-to-end latency, ms (median) | 1.327 | 1.448 | +0.121 | overhead_*.jsonl latency_ms |
| End-to-end latency, ms (p95) | 2.32 | 2.282 | -0.038 | overhead_*.jsonl latency_ms |

## Table 2 - Gateway work per message without network (bench_verify.json)

| Mode | n | median µs | mean µs | p95 µs | bytes |
|---|---|---|---|---|---|
| plain | 20000 | 2.78 | 3.63 | 4.95 | 76 |
| hmac | 20000 | 10.93 | 18.25 | 30.0 | 151 |

## Table 3 - Test vectors (test_vectors.json, vectors_gateway.jsonl)

| ID | Vector | Expected | Observed | Result |
|---|---|---|---|---|
| V01 | changed reading: tag made for 23.0, temp_c changed to 85.0 | bad_tag | bad_tag | PASS |
| V02 | wrong key: sensor-A message tagged with sensor-B key (impersonation) | bad_tag | bad_tag | PASS |
| V03 | missing tag (original Session 3 format) | missing_tag | missing_tag | PASS |
| V04 | fresh valid sensor-A message (replay source) | accepted | accepted | PASS |
| V05 | replay: the exact bytes of V04 sent again | replay_or_old_seq | replay_or_old_seq | PASS |
| V06 | old sequence number with a valid tag and fresh time (seq 2) | replay_or_old_seq | replay_or_old_seq | PASS |
| V07 | stale: valid tag, sent_at 60 s in the past (window 30 s) | stale_timestamp | stale_timestamp | PASS |
| V08 | future timestamp: valid tag, sent_at 60 s ahead | future_timestamp | future_timestamp | PASS |
| V09 | unknown device sensor-X with its own random key | unknown_device | unknown_device | PASS |
| V10 | tag truncated to 32 hex characters | bad_tag_format | bad_tag_format | PASS |
| V11 | valid sensor-B message after the attacks | accepted | accepted | PASS |
| V12 | valid sensor-A message after the attacks (counter not moved by rejects) | accepted | accepted | PASS |

Accepted messages by device in the same run: {'sensor-B': 11, 'sensor-A': 12} (vectors_gateway.jsonl)
Rejections logged by reason: {'bad_tag': 2, 'missing_tag': 1, 'replay_or_old_seq': 2, 'stale_timestamp': 1, 'future_timestamp': 1, 'unknown_device': 1, 'bad_tag_format': 1} (rejections.jsonl, 9 lines)

## Table 4 - Sensor reboot and gateway restart (reboot_gateway.jsonl)

| # | seq range | messages | gateway result |
|---|---|---|---|
| 1 | 1..5 | 5 | accepted |
| 2 | 1..5 | 5 | replay_or_old_seq |
| 3 | 6..10 | 5 | accepted |
| 4 | 1..3 | 3 | replay_or_old_seq |
| 5 | 11..13 | 3 | accepted |

Provisioning 100 sensors: 0.097 s, gateway key table 8303 bytes (provision_fleet100.txt)

## Table 5 - One TLS message (Session 4 evidence) vs one HMAC datagram

| Source | connection (client port) | packets | TCP payload bytes | packets with data |
|---|---|---|---|---|
| /opt/rss-session4/data/hw-size-short.txt | 36006 | 17 | 2632 | 8 |
| /opt/rss-session4/data/hw-size-long.txt | 56878 | 17 | 2652 | 8 |
| overhead_hmac.jsonl (this run) | UDP, no connection | 1 | 154.0 | 1 |
