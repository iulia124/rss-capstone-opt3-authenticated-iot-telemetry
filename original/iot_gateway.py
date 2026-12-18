#!/usr/bin/env python3
"""Isolated Wi-Fi IoT exercise: bounded UDP telemetry gateway, not a CoAP/MQTT broker."""
import argparse
import json
import signal
import socket
import time
from pathlib import Path

RUNNING = True

def shutdown(_signal, _frame):
    global RUNNING
    RUNNING = False

def main():
    p = argparse.ArgumentParser(description='Classroom UDP telemetry receiver')
    p.add_argument('--bind', default='10.0.0.2')
    p.add_argument('--port', type=int, default=56830)
    p.add_argument('--log', default='/opt/sdwn-lab/state/iot-gateway.jsonl')
    a = p.parse_args()
    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)
    Path(a.log).parent.mkdir(parents=True, exist_ok=True)
    count = 0
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock, \
            open(a.log, 'a', encoding='utf-8', buffering=1) as log:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((a.bind, a.port))
        sock.settimeout(1.0)
        print(f'GATEWAY READY on {a.bind}:{a.port}', flush=True)
        while RUNNING:
            try:
                data, source = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                payload = json.loads(data.decode('utf-8'))
                device = str(payload['device'])[:40]
                temp = float(payload['temp_c'])
                seq = int(payload['seq'])
                if not (-50 <= temp <= 150):
                    raise ValueError('temperature outside accepted input range')
                record = {'ts':round(time.time(), 3), 'src_ip':source[0],
                          'device':device, 'seq':seq, 'temp_c':temp,
                          'application_anomaly': bool(temp >= 70)}
            except (KeyError, UnicodeError, ValueError, TypeError, json.JSONDecodeError) as exc:
                record = {'ts':round(time.time(), 3), 'src_ip':source[0],
                          'error':f'invalid telemetry: {type(exc).__name__}'}
            count += 1
            log.write(json.dumps(record, sort_keys=True)+'\n')
            if count <= 6 or count % 20 == 0:
                print(json.dumps(record, sort_keys=True), flush=True)
    print('GATEWAY STOPPED', flush=True)

if __name__ == '__main__':
    main()
