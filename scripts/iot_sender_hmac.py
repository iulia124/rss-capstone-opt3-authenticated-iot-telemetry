#!/usr/bin/env python3
"""Sends bounded classroom UDP sensor readings inside the 10.0.0.0/24 lab.

Capstone Option 3 copy of Session 3 iot_sender.py:
  --mode hmac  adds an HMAC-SHA256 tag over a canonical form of
               (device, seq, sent_at, temp_c), with the device's own key.
  --mode plain behaves like the original (no tag) and is the baseline.
  --seq-state  keeps the sequence counter in a file, so that a reboot
               (a new process) continues the counter instead of restarting at 1.
"""
import argparse
import hashlib
import hmac
import json
import os
import socket
import time

CANON_VERSION = 'v1'


def canonical(device, seq, sent_at, temp_c):
    """Byte string that is authenticated. Must match the gateway exactly."""
    body = json.dumps({'device': device, 'seq': seq, 'sent_at': sent_at,
                       'temp_c': temp_c}, sort_keys=True, separators=(',', ':'))
    return (CANON_VERSION + '\n' + body).encode('utf-8')


def make_tag(key, device, seq, sent_at, temp_c):
    return hmac.new(key, canonical(device, seq, sent_at, temp_c), hashlib.sha256).hexdigest()


def load_key(path):
    with open(path, 'r', encoding='ascii') as f:
        key = bytes.fromhex(f.read().strip())
    if len(key) < 32:
        raise ValueError('key shorter than 32 bytes')
    return key


def read_seq(path):
    try:
        with open(path, 'r', encoding='ascii') as f:
            return int(f.read().strip() or 0)
    except FileNotFoundError:
        return 0


def write_seq(path, seq):
    # Write-ahead: the counter is stored BEFORE the message leaves, so a crash
    # can skip a number but can never send the same number twice.
    tmp = path + '.tmp'
    with open(tmp, 'w', encoding='ascii') as f:
        f.write(str(seq))
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def main():
    p = argparse.ArgumentParser(description='Simulated IoT sensor traffic')
    p.add_argument('--device', required=True)
    p.add_argument('--target', default='10.0.0.2')
    p.add_argument('--port', type=int, default=56830)
    p.add_argument('--count', type=int, default=5)
    p.add_argument('--interval', type=float, default=0.4)
    p.add_argument('--temp', type=float, default=23.0)
    p.add_argument('--mode', choices=('plain', 'hmac'), default='hmac')
    p.add_argument('--key-file', help='hex key of this device (hmac mode)')
    p.add_argument('--seq-state', help='file that keeps the counter across reboots')
    a = p.parse_args()
    if a.target not in ('10.0.0.2', '127.0.0.1'):
        p.error('only the lab gateway 10.0.0.2 (or local test 127.0.0.1) is allowed')
    if not 1 <= a.count <= 100 or not 0.01 <= a.interval <= 5:
        p.error('count must be 1..100 and interval 0.01..5 seconds')
    if not (0 < a.port < 65536):
        p.error('invalid UDP port')
    if a.mode == 'hmac' and not a.key_file:
        p.error('--key-file is required in hmac mode')
    key = load_key(a.key_file) if a.mode == 'hmac' else None
    device = a.device[:40]
    start = read_seq(a.seq_state) if a.seq_state else 0
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        for seq in range(start + 1, start + a.count + 1):
            if a.seq_state:
                write_seq(a.seq_state, seq)
            # 6 decimals (microseconds) in BOTH modes, so that the byte
            # comparison plain vs hmac is fair and latency can be measured.
            obj = {'device': device, 'seq': seq,
                   'temp_c': a.temp, 'sent_at': round(time.time(), 6)}
            if key is not None:
                obj['tag'] = make_tag(key, device, seq, obj['sent_at'], a.temp)
            sock.sendto(json.dumps(obj).encode('utf-8'), (a.target, a.port))
            time.sleep(a.interval)
    print(f'SENT {a.count} UDP telemetry packets ({a.mode}) from {device} '
          f'seq {start + 1}..{start + a.count} to {a.target}:{a.port}', flush=True)


if __name__ == '__main__':
    main()
