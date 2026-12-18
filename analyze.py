#!/usr/bin/env python3
"""Capstone Option 3 - turn the evidence of one run into tables and plots.

Usage (no sudo, venv python for matplotlib):
    ~/mininet-wifi-venv/bin/python ~/RSS/Capstone_Opt3/analyze.py [run_dir]
Writes <run_dir>/results.json, results.md and fig_*.png.
Every number in results.md names the evidence file it comes from.
"""
import glob
import json
import os
import re
import statistics
import struct
import sys
from collections import Counter, OrderedDict

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
S4 = '/opt/rss-session4/data'


def jl(path):
    with open(path, 'r', encoding='utf-8') as f:
        return [json.loads(x) for x in f if x.strip()]


def pct(xs, q):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(q * len(xs)))]


def stats(xs):
    return OrderedDict(n=len(xs), median=round(statistics.median(xs), 3),
                       mean=round(statistics.fmean(xs), 3), p95=round(pct(xs, 0.95), 3),
                       max=round(max(xs), 3))


def pcap_lengths(path):
    """Frame lengths (bytes on the station interface) from a classic pcap file."""
    out = []
    with open(path, 'rb') as f:
        gh = f.read(24)
        if len(gh) < 24:
            return out
        endian = '<' if gh[:4] in (b'\xd4\xc3\xb2\xa1', b'\x4d\x3c\xb2\xa1') else '>'
        while True:
            h = f.read(16)
            if len(h) < 16:
                break
            _s, _us, incl, orig = struct.unpack(endian + 'IIII', h)
            f.seek(incl, 1)
            out.append(orig)
    return out


def tls_session(path):
    """Packets and TCP payload bytes of each TLS connection in a Session 4 tcpdump text file."""
    conns = {}
    pat = re.compile(r'IP 10\.0\.0\.(\d+)\.(\d+) > 10\.0\.0\.(\d+)\.(\d+):.* length (\d+)')
    for line in open(path, 'r', encoding='utf-8', errors='replace'):
        m = pat.search(line)
        if not m:
            continue
        a_port, b_port, ln = int(m.group(2)), int(m.group(4)), int(m.group(5))
        client = a_port if b_port == 8443 else b_port
        c = conns.setdefault(client, {'packets': 0, 'payload_bytes': 0, 'data_packets': 0})
        c['packets'] += 1
        c['payload_bytes'] += ln
        c['data_packets'] += 1 if ln > 0 else 0
    return conns


def main():
    run = sys.argv[1] if len(sys.argv) > 1 else sorted(glob.glob(os.path.join(HERE, 'evidence', 'run_*')))[-1]
    R = OrderedDict(run_dir=run)
    md = ['# Results of %s' % os.path.basename(run), '']

    def f(name):
        return os.path.join(run, name)

    # ---- overhead -------------------------------------------------------
    ov = OrderedDict()
    for mode in ('plain', 'hmac'):
        recs = [r for r in jl(f('overhead_%s.jsonl' % mode))]
        acc = [r for r in recs if r.get('accepted')]
        frames = []
        for p in sorted(glob.glob(f('overhead_%s_rep*.pcap' % mode))):
            frames += pcap_lengths(p)
        ov[mode] = OrderedDict(
            file='overhead_%s.jsonl' % mode, received=len(recs), accepted=len(acc),
            rejected=len(recs) - len(acc),
            udp_payload_bytes=stats([r['rx_bytes'] for r in recs]),
            frame_bytes=stats(frames) if frames else None, frames_captured=len(frames),
            proc_us=stats([r['proc_us'] for r in acc]),
            latency_ms=stats([r['latency_ms'] for r in acc]))
    R['overhead'] = ov
    sent_per_mode = None
    so = f('senders_overhead.out')
    if os.path.exists(so):
        sent = Counter()
        for line in open(so):
            m = re.match(r'SENT (\d+) UDP telemetry packets \((\w+)\)', line)
            if m:
                sent[m.group(2)] += int(m.group(1))
        sent_per_mode = dict(sent)
    R['overhead_sent'] = sent_per_mode
    p, h = ov['plain'], ov['hmac']
    md += ['## Table 1 - Overhead, plain vs HMAC (Task 4)', '',
           '| Metric | plain | HMAC | Δ | Source file |', '|---|---|---|---|---|',
           '| Messages sent (senders) | %s | %s | | senders_overhead.out |' % (
               (sent_per_mode or {}).get('plain'), (sent_per_mode or {}).get('hmac')),
           '| Messages received / accepted | %d / %d | %d / %d | | overhead_{plain,hmac}.jsonl |' % (
               p['received'], p['accepted'], h['received'], h['accepted']),
           '| UDP payload bytes / msg (median) | %s | %s | +%s | overhead_*.jsonl rx_bytes |' % (
               p['udp_payload_bytes']['median'], h['udp_payload_bytes']['median'],
               round(h['udp_payload_bytes']['median'] - p['udp_payload_bytes']['median'], 1))]
    if p['frame_bytes'] and h['frame_bytes']:
        md.append('| Frame bytes at sta2-wlan0 (median) | %s | %s | +%s | overhead_*_rep*.pcap (%d / %d frames) |' % (
            p['frame_bytes']['median'], h['frame_bytes']['median'],
            round(h['frame_bytes']['median'] - p['frame_bytes']['median'], 1),
            p['frames_captured'], h['frames_captured']))
    for k, lab in (('proc_us', 'Gateway parse+verify time, µs'), ('latency_ms', 'End-to-end latency, ms')):
        for s in ('median', 'p95'):
            md.append('| %s (%s) | %s | %s | %+.3f | overhead_*.jsonl %s |' % (
                lab, s, p[k][s], h[k][s], h[k][s] - p[k][s], k))
    bv = f('bench_verify.json')
    if os.path.exists(bv):
        b = json.load(open(bv))
        R['bench'] = b
        md += ['', '## Table 2 - Gateway work per message without network (bench_verify.json)', '',
               '| Mode | n | median µs | mean µs | p95 µs | bytes |', '|---|---|---|---|---|---|']
        for mode in ('plain', 'hmac'):
            x = b[mode]
            md.append('| %s | %d | %s | %s | %s | %d |' % (mode, x['n'], x['median_us'], x['mean_us'],
                                                           x['p95_us'], x['bytes']))

    # ---- test vectors ----------------------------------------------------
    tv = json.load(open(f('test_vectors.json')))
    R['test_vectors'] = [{k: v for k, v in t.items() if k != 'gateway_record'} for t in tv]
    vg = jl(f('vectors_gateway.jsonl'))
    valid_by_dev = Counter(r['device'] for r in vg if r.get('accepted'))
    R['vectors_valid_accepted'] = dict(valid_by_dev)
    md += ['', '## Table 3 - Test vectors (test_vectors.json, vectors_gateway.jsonl)', '',
           '| ID | Vector | Expected | Observed | Result |', '|---|---|---|---|---|']
    for t in tv:
        md.append('| %s | %s | %s | %s | %s |' % (t['id'], t['description'], t['expected'], t['observed'], t['result']))
    md.append('')
    md.append('Accepted messages by device in the same run: %s (vectors_gateway.jsonl)' % dict(valid_by_dev))
    rej = jl(f('rejections.jsonl'))
    R['rejection_reasons'] = dict(Counter(r['reason'] for r in rej))
    md.append('Rejections logged by reason: %s (rejections.jsonl, %d lines)' % (R['rejection_reasons'], len(rej)))

    # ---- reboot ------------------------------------------------------------
    rb = jl(f('reboot_gateway.jsonl'))
    steps = []
    for r in rb:
        seq = r.get('seq', r.get('claimed_seq'))
        res = 'accepted' if r.get('accepted') else r.get('reason')
        steps.append((seq, res))
    groups = []
    for seq, res in steps:
        if groups and groups[-1]['result'] == res and seq == groups[-1]['last'] + 1:
            groups[-1]['last'] = seq
            groups[-1]['n'] += 1
        else:
            groups.append({'first': seq, 'last': seq, 'n': 1, 'result': res})
    R['reboot'] = groups
    md += ['', '## Table 4 - Sensor reboot and gateway restart (reboot_gateway.jsonl)', '',
           '| # | seq range | messages | gateway result |', '|---|---|---|---|']
    for i, g in enumerate(groups, 1):
        md.append('| %d | %s..%s | %d | %s |' % (i, g['first'], g['last'], g['n'], g['result']))

    # ---- fleet provisioning --------------------------------------------------
    pf = f('provision_fleet100.txt')
    if os.path.exists(pf):
        txt = open(pf).read()
        m1, m2 = re.search(r'elapsed_s ([\d.]+)', txt), re.search(r'gateway_table_bytes (\d+)', txt)
        R['fleet100'] = {'elapsed_s': float(m1.group(1)) if m1 else None,
                         'gateway_table_bytes': int(m2.group(1)) if m2 else None}
        md += ['', 'Provisioning 100 sensors: %s s, gateway key table %s bytes (provision_fleet100.txt)' % (
            R['fleet100']['elapsed_s'], R['fleet100']['gateway_table_bytes'])]

    # ---- HMAC vs TLS (stretch) ------------------------------------------------
    tls = {}
    for name in ('hw-size-short.txt', 'hw-size-long.txt'):
        pth = os.path.join(S4, name)
        if os.path.exists(pth):
            tls[name] = tls_session(pth)
    R['tls_s4'] = tls
    if tls:
        md += ['', '## Table 5 - One TLS message (Session 4 evidence) vs one HMAC datagram', '',
               '| Source | connection (client port) | packets | TCP payload bytes | packets with data |',
               '|---|---|---|---|---|']
        for name, conns in tls.items():
            for port, c in conns.items():
                md.append('| /opt/rss-session4/data/%s | %s | %d | %d | %d |' % (
                    name, port, c['packets'], c['payload_bytes'], c['data_packets']))
        md.append('| overhead_hmac.jsonl (this run) | UDP, no connection | 1 | %s | 1 |' % h['udp_payload_bytes']['median'])

    # ---- plots -------------------------------------------------------------------
    fig, ax = plt.subplots(figsize=(6, 3.4))
    for mode, col in (('plain', '#4C78A8'), ('hmac', '#E45756')):
        xs = sorted(r['latency_ms'] for r in jl(f('overhead_%s.jsonl' % mode)) if r.get('accepted'))
        ys = [(i + 1) / len(xs) for i in range(len(xs))]
        ax.step(xs, ys, where='post', label='%s (n=%d)' % (mode, len(xs)), color=col)
    allx = sorted(r['latency_ms'] for m in ('plain', 'hmac') for r in jl(f('overhead_%s.jsonl' % m)) if r.get('accepted'))
    ax.set_xlim(0, pct(allx, 0.99) * 1.5)
    ax.set_xlabel('end-to-end latency (ms); x axis cut at 1.5 x p99, max in Table 1')
    ax.set_ylabel('fraction of messages')
    ax.set_title('Latency CDF - overhead_{plain,hmac}.jsonl')
    ax.grid(alpha=.3)
    ax.legend()
    fig.tight_layout()
    fig.savefig(f('fig_latency_cdf.png'), dpi=150)
    plt.close(fig)

    fig, ax = plt.subplots(figsize=(6, 3.4))
    data = [[r['proc_us'] for r in jl(f('overhead_%s.jsonl' % m)) if r.get('accepted')] for m in ('plain', 'hmac')]
    ax.boxplot(data, showfliers=False)
    ax.set_xticks([1, 2], ['plain', 'hmac'])
    ax.set_ylabel('gateway parse+verify time (µs)')
    ax.set_title('Per-message gateway time - overhead_*.jsonl')
    ax.grid(alpha=.3, axis='y')
    fig.tight_layout()
    fig.savefig(f('fig_proc_time.png'), dpi=150)
    plt.close(fig)

    with open(f('results.json'), 'w') as fh:
        json.dump(R, fh, indent=1)
    with open(f('results.md'), 'w') as fh:
        fh.write('\n'.join(md) + '\n')
    print('\n'.join(md))
    print('\nWROTE results.json, results.md, fig_latency_cdf.png, fig_proc_time.png in', run)


if __name__ == '__main__':
    main()
