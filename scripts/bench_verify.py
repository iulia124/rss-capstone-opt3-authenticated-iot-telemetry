#!/usr/bin/env python3
"""Micro-benchmark of the gateway's per-message work, without the network.

plain: json.loads + field extraction (what the original gateway does)
hmac : json.loads + Verifier.check (HMAC-SHA256 + compare_digest + freshness + seq)
Repeated N times; prints median and p95 per message in microseconds.
"""
import argparse
import json
import os
import statistics
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from iot_gateway_hmac import Verifier  # noqa: E402
from iot_sender_hmac import make_tag  # noqa: E402


def main():
    p = argparse.ArgumentParser()
    p.add_argument('-n', type=int, default=20000)
    p.add_argument('--out')
    a = p.parse_args()
    key = os.urandom(32)
    v = Verifier({'sensor-A': key}, 1e9, 1e9, None)
    now = time.time()
    plain_msgs, hmac_msgs = [], []
    for s in range(1, a.n + 1):
        obj = {'device': 'sensor-A', 'seq': s, 'temp_c': 23.0, 'sent_at': round(now, 6)}
        plain_msgs.append(json.dumps(obj).encode())
        obj['tag'] = make_tag(key, 'sensor-A', s, obj['sent_at'], 23.0)
        hmac_msgs.append(json.dumps(obj).encode())
    res = {}
    for mode, msgs in (('plain', plain_msgs), ('hmac', hmac_msgs)):
        times = []
        for data in msgs:
            t0 = time.perf_counter_ns()
            payload = json.loads(data.decode('utf-8'))
            if mode == 'plain':
                _ = (str(payload['device'])[:40], float(payload['temp_c']), int(payload['seq']))
            else:
                d, s, _t, _s = v.check(payload, now)
                v.last_seq[d] = s
            times.append((time.perf_counter_ns() - t0) / 1000)
        times.sort()
        res[mode] = {'n': len(times), 'median_us': round(statistics.median(times), 2),
                     'mean_us': round(statistics.fmean(times), 2),
                     'p95_us': round(times[int(0.95 * len(times))], 2),
                     'bytes': len(msgs[0])}
        print('%-5s n=%d median=%.2f us mean=%.2f us p95=%.2f us bytes=%d' % (
            mode, len(times), res[mode]['median_us'], res[mode]['mean_us'], res[mode]['p95_us'],
            res[mode]['bytes']))
    if a.out:
        with open(a.out, 'w', encoding='utf-8') as f:
            json.dump(res, f, indent=1)


if __name__ == '__main__':
    main()
