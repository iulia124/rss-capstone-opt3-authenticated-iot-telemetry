#!/usr/bin/env python3
"""Test vectors for the authenticated gateway (Capstone Option 3, Task 3).

Sends crafted messages to the gateway, then reads the gateway log and prints
PASS/FAIL for each vector against its expected outcome. The harness holds the
sensor keys only to BUILD the vectors (for example a valid message that is
then replayed byte-for-byte); the gateway gets no hint about which is which.

Run after both real sensors have sent seq 1..N (the orchestrator does that),
from the attacker's station (sta3 in run_capstone.py).
"""
import argparse
import hashlib
import hmac
import json
import os
import socket
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from iot_sender_hmac import canonical, load_key  # noqa: E402


def tag(key, d, s, t, v):
    return hmac.new(key, canonical(d, s, t, v), hashlib.sha256).hexdigest()


def msg(d, s, t, v, key=None, tag_for=None):
    obj = {'device': d, 'seq': s, 'temp_c': v, 'sent_at': t}
    if key is not None:
        dd, ss, tt, vv = tag_for if tag_for else (d, s, t, v)
        obj['tag'] = tag(key, dd, ss, tt, vv)
    return json.dumps(obj).encode('utf-8')


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--target', default='10.0.0.2')
    p.add_argument('--port', type=int, default=56830)
    p.add_argument('--keys', required=True, help='folder with sensor-A.key and sensor-B.key')
    p.add_argument('--log', required=True, help='gateway JSONL log to check')
    p.add_argument('--next-a', type=int, required=True, help='first unused seq of sensor-A')
    p.add_argument('--next-b', type=int, required=True, help='first unused seq of sensor-B')
    p.add_argument('--window', type=float, default=30.0)
    p.add_argument('--out', help='write the PASS/FAIL table here as JSON')
    a = p.parse_args()
    if a.target not in ('10.0.0.2', '127.0.0.1'):
        p.error('only the lab gateway is allowed')
    ka = load_key(os.path.join(a.keys, 'sensor-A.key'))
    kb = load_key(os.path.join(a.keys, 'sensor-B.key'))
    na, nb = a.next_a, a.next_b
    now = time.time

    with open(a.log, 'r', encoding='utf-8') as f:
        start_line = sum(1 for _ in f)

    vectors = []  # (id, description, expected, bytes)

    def add(vid, desc, expected, data):
        vectors.append((vid, desc, expected, data))

    t = round(now(), 6)
    add('V01', 'changed reading: tag made for 23.0, temp_c changed to 85.0', 'bad_tag',
        msg('sensor-A', na, t, 85.0, ka, tag_for=('sensor-A', na, t, 23.0)))
    add('V02', 'wrong key: sensor-A message tagged with sensor-B key (impersonation)', 'bad_tag',
        msg('sensor-A', na + 1, t, 23.0, kb))
    add('V03', 'missing tag (original Session 3 format)', 'missing_tag',
        msg('sensor-A', na + 2, t, 23.0))
    valid = msg('sensor-A', na + 3, round(now(), 6), 23.0, ka)
    add('V04', 'fresh valid sensor-A message (replay source)', 'accepted', valid)
    add('V05', 'replay: the exact bytes of V04 sent again', 'replay_or_old_seq', valid)
    add('V06', 'old sequence number with a valid tag and fresh time (seq 2)', 'replay_or_old_seq',
        msg('sensor-A', 2, round(now(), 6), 23.0, ka))
    old = round(now() - 2 * a.window, 6)
    add('V07', f'stale: valid tag, sent_at {2 * a.window:.0f} s in the past (window {a.window:.0f} s)',
        'stale_timestamp', msg('sensor-A', na + 4, old, 23.0, ka))
    fut = round(now() + 60, 6)
    add('V08', 'future timestamp: valid tag, sent_at 60 s ahead', 'future_timestamp',
        msg('sensor-A', na + 5, fut, 23.0, ka))
    add('V09', 'unknown device sensor-X with its own random key', 'unknown_device',
        msg('sensor-X', 1, round(now(), 6), 23.0, os.urandom(32)))
    add('V10', 'tag truncated to 32 hex characters', 'bad_tag_format',
        json.dumps({'device': 'sensor-A', 'seq': na + 6, 'temp_c': 23.0, 'sent_at': round(now(), 6),
                    'tag': '0' * 32}).encode())
    add('V11', 'valid sensor-B message after the attacks', 'accepted',
        msg('sensor-B', nb, round(now(), 6), 22.5, kb))
    add('V12', 'valid sensor-A message after the attacks (counter not moved by rejects)', 'accepted',
        msg('sensor-A', na + 7, round(now(), 6), 23.1, ka))

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        for vid, desc, exp, data in vectors:
            if vid in ('V07', 'V08'):
                pass  # timestamps were fixed when the vector was built
            s.sendto(data, (a.target, a.port))
            time.sleep(0.3)
    time.sleep(1.5)

    with open(a.log, 'r', encoding='utf-8') as f:
        lines = [json.loads(x) for x in f.readlines()[start_line:]]
    results = []
    ok_all = True
    print('%-4s %-18s %-18s %-5s %s' % ('ID', 'EXPECTED', 'OBSERVED', 'RES', 'DESCRIPTION'))
    for i, (vid, desc, exp, data) in enumerate(vectors):
        rec = lines[i] if i < len(lines) else None
        obs = 'NO_RECORD' if rec is None else ('accepted' if rec.get('accepted') else rec.get('reason'))
        res = 'PASS' if obs == exp else 'FAIL'
        ok_all &= res == 'PASS'
        print('%-4s %-18s %-18s %-5s %s' % (vid, exp, obs, res, desc), flush=True)
        results.append({'id': vid, 'description': desc, 'expected': exp, 'observed': obs,
                        'result': res, 'bytes': len(data), 'gateway_record': rec})
    print('TEST VECTORS: %d/%d PASS' % (sum(r['result'] == 'PASS' for r in results), len(results)))
    if a.out:
        with open(a.out, 'w', encoding='utf-8') as f:
            json.dump(results, f, indent=1)
    return 0 if ok_all else 1


if __name__ == '__main__':
    sys.exit(main())
