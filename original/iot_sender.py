#!/usr/bin/env python3
"""Sends bounded classroom UDP sensor readings inside the 10.0.0.0/24 lab."""
import argparse
import json
import socket
import time

def main():
    p = argparse.ArgumentParser(description='Simulated IoT sensor traffic')
    p.add_argument('--device', required=True)
    p.add_argument('--target', default='10.0.0.2')
    p.add_argument('--port', type=int, default=56830)
    p.add_argument('--count', type=int, default=5)
    p.add_argument('--interval', type=float, default=0.4)
    p.add_argument('--temp', type=float, default=23.0)
    a = p.parse_args()
    if a.target not in ('10.0.0.2', '127.0.0.1'):
        p.error('only the lab gateway 10.0.0.2 (or local test 127.0.0.1) is allowed')
    if not 1 <= a.count <= 100 or not 0.01 <= a.interval <= 5:
        p.error('count must be 1..100 and interval 0.01..5 seconds')
    if not (0 < a.port < 65536):
        p.error('invalid UDP port')
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        for seq in range(1, a.count+1):
            obj = {'device': a.device[:40], 'seq':seq,
                   'temp_c':a.temp, 'sent_at':round(time.time(),3)}
            sock.sendto(json.dumps(obj).encode('utf-8'), (a.target,a.port))
            time.sleep(a.interval)
    print(f'SENT {a.count} UDP telemetry packets from {a.device} to {a.target}:{a.port}', flush=True)

if __name__ == '__main__':
    main()
