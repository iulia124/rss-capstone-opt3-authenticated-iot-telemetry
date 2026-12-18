#!/usr/bin/env python3
"""Isolated Wi-Fi IoT exercise: bounded UDP telemetry gateway, not a CoAP/MQTT broker.

Capstone Option 3 copy of Session 3 iot_gateway.py:
  --mode hmac  accepts a reading only if
                 1. the device is enrolled (has a key in --keys),
                 2. its HMAC-SHA256 tag over the canonical form is correct
                    (constant-time hmac.compare_digest),
                 3. sent_at is inside the freshness window,
                 4. seq is strictly greater than the last accepted seq.
               Every rejection is logged with its reason (--reject-log).
  --mode plain behaves like the original (trusts the device name) and is
               the baseline for the overhead measurement.
Each record also carries rx_bytes, proc_us (parse + verify time) and
latency_ms (receive time - sent_at; all stations share the VM clock).
"""
import argparse
import hashlib
import hmac
import json
import os
import signal
import socket
import time
from pathlib import Path

RUNNING = True
CANON_VERSION = 'v1'


def shutdown(_signal, _frame):
    global RUNNING
    RUNNING = False


def canonical(device, seq, sent_at, temp_c):
    """Byte string that is authenticated. Must match the sender exactly."""
    body = json.dumps({'device': device, 'seq': seq, 'sent_at': sent_at,
                       'temp_c': temp_c}, sort_keys=True, separators=(',', ':'))
    return (CANON_VERSION + '\n' + body).encode('utf-8')


class Reject(Exception):
    """A message that must not be accepted; args[0] is the reason code."""


class Verifier:
    def __init__(self, keys, window, skew, state_path):
        self.keys = keys
        self.window = window
        self.skew = skew
        self.state_path = state_path
        self.last_seq = {}
        if state_path and os.path.exists(state_path):
            with open(state_path, 'r', encoding='utf-8') as f:
                self.last_seq = {k: int(v) for k, v in json.load(f).items()}

    def save(self):
        if not self.state_path:
            return
        tmp = self.state_path + '.tmp'
        with open(tmp, 'w', encoding='utf-8') as f:
            json.dump(self.last_seq, f, sort_keys=True)
        os.replace(tmp, self.state_path)

    def check(self, payload, now):
        device = payload.get('device')
        if not isinstance(device, str) or not device or len(device) > 40:
            raise Reject('bad_device_field')
        key = self.keys.get(device)
        if key is None:
            raise Reject('unknown_device')
        tag = payload.get('tag')
        if tag is None:
            raise Reject('missing_tag')
        if not isinstance(tag, str) or len(tag) != 64:
            raise Reject('bad_tag_format')
        seq, sent_at, temp = payload.get('seq'), payload.get('sent_at'), payload.get('temp_c')
        if not isinstance(seq, int) or isinstance(seq, bool) or seq < 1:
            raise Reject('bad_seq_field')
        if not isinstance(sent_at, (int, float)) or isinstance(sent_at, bool):
            raise Reject('bad_time_field')
        if not isinstance(temp, (int, float)) or isinstance(temp, bool):
            raise Reject('bad_reading_field')
        expected = hmac.new(key, canonical(device, seq, sent_at, temp), hashlib.sha256).hexdigest()
        # Constant-time comparison: the time taken does not reveal how many
        # leading characters of a forged tag were right.
        if not hmac.compare_digest(expected, tag):
            raise Reject('bad_tag')
        # Only authenticated values are trusted from here on.
        if sent_at < now - self.window:
            raise Reject('stale_timestamp')
        if sent_at > now + self.skew:
            raise Reject('future_timestamp')
        if seq <= self.last_seq.get(device, 0):
            raise Reject('replay_or_old_seq')
        if not (-50 <= temp <= 150):
            raise Reject('reading_out_of_range')
        return device, seq, float(temp), float(sent_at)

    def commit(self, device, seq):
        # Called only after every check passed, so a rejected message can
        # never move the counter.
        self.last_seq[device] = seq
        self.save()


def load_keys(path):
    with open(path, 'r', encoding='utf-8') as f:
        raw = json.load(f)
    return {dev: bytes.fromhex(hexkey) for dev, hexkey in raw.items()}


def main():
    p = argparse.ArgumentParser(description='Classroom UDP telemetry receiver')
    p.add_argument('--bind', default='10.0.0.2')
    p.add_argument('--port', type=int, default=56830)
    p.add_argument('--log', default='/opt/sdwn-lab/state/iot-gateway.jsonl')
    p.add_argument('--mode', choices=('plain', 'hmac'), default='hmac')
    p.add_argument('--keys', help='JSON {device: hex key} of enrolled sensors')
    p.add_argument('--window', type=float, default=30.0, help='max message age, seconds')
    p.add_argument('--skew', type=float, default=2.0, help='max clock skew into the future, seconds')
    p.add_argument('--state', help='JSON file with the last accepted seq per device')
    p.add_argument('--reject-log', help='JSONL file, one line per rejected message')
    a = p.parse_args()
    if a.mode == 'hmac' and not a.keys:
        p.error('--keys is required in hmac mode')
    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)
    Path(a.log).parent.mkdir(parents=True, exist_ok=True)
    verifier = Verifier(load_keys(a.keys), a.window, a.skew, a.state) if a.mode == 'hmac' else None
    rejlog = open(a.reject_log, 'a', encoding='utf-8', buffering=1) if a.reject_log else None
    count = 0
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock, \
            open(a.log, 'a', encoding='utf-8', buffering=1) as log:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((a.bind, a.port))
        sock.settimeout(1.0)
        print(f'GATEWAY READY ({a.mode}) on {a.bind}:{a.port}', flush=True)
        while RUNNING:
            try:
                data, source = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            rx = time.time()
            t0 = time.perf_counter_ns()
            payload = None
            base = {'ts': round(rx, 6), 'src_ip': source[0], 'rx_bytes': len(data), 'mode': a.mode}
            try:
                payload = json.loads(data.decode('utf-8'))
                if not isinstance(payload, dict):
                    raise ValueError('not an object')
                if verifier is not None:
                    device, seq, temp, sent_at = verifier.check(payload, rx)
                else:
                    device = str(payload['device'])[:40]
                    temp = float(payload['temp_c'])
                    seq = int(payload['seq'])
                    sent_at = float(payload['sent_at'])
                    if not (-50 <= temp <= 150):
                        raise ValueError('temperature outside accepted input range')
                proc_ns = time.perf_counter_ns() - t0
                if verifier is not None:
                    verifier.commit(device, seq)
                record = dict(base, accepted=True, device=device, seq=seq, temp_c=temp,
                              application_anomaly=bool(temp >= 70), proc_us=round(proc_ns / 1000, 2),
                              latency_ms=round((rx - sent_at) * 1000, 3))
            except Reject as exc:
                proc_ns = time.perf_counter_ns() - t0
                claimed = payload.get('device')
                record = dict(base, accepted=False, reason=exc.args[0],
                              claimed_device=str(claimed)[:40] if claimed is not None else None,
                              claimed_seq=payload.get('seq'), proc_us=round(proc_ns / 1000, 2))
                if rejlog:
                    rejlog.write(json.dumps(record, sort_keys=True) + '\n')
            except (KeyError, UnicodeError, ValueError, TypeError, json.JSONDecodeError) as exc:
                record = dict(base, accepted=False, reason=f'invalid_telemetry_{type(exc).__name__}')
                if rejlog:
                    rejlog.write(json.dumps(record, sort_keys=True) + '\n')
            count += 1
            log.write(json.dumps(record, sort_keys=True) + '\n')
            if count <= 6 or count % 20 == 0 or not record['accepted']:
                print(json.dumps(record, sort_keys=True), flush=True)
    if rejlog:
        rejlog.close()
    print('GATEWAY STOPPED', flush=True)


if __name__ == '__main__':
    main()
