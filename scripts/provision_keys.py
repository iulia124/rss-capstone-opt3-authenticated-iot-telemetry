#!/usr/bin/env python3
"""Provision one HMAC key per sensor (Capstone Option 3).

Each device key is derived from a master secret with HMAC-SHA256 as a KDF:
    key(device) = HMAC-SHA256(master, "rss-iot-key-v1|" + device)
The master secret stays with the provisioning station (offline in a real
deployment). Each sensor receives ONLY its own key file; the gateway receives
a JSON table of the enrolled devices' keys. Re-deriving is deterministic, so a
lost gateway table can be rebuilt from the master and the device list, and a
single device can be revoked by removing it from the table.

Usage:
    python3 provision_keys.py --out ../keys sensor-A sensor-B
    python3 provision_keys.py --out ../keys/fleet100 --fleet 100
"""
import argparse
import hashlib
import hmac
import json
import os
import secrets


def derive(master, device):
    return hmac.new(master, b'rss-iot-key-v1|' + device.encode('utf-8'), hashlib.sha256).digest()


def write_private(path, text):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w', encoding='ascii') as f:
        f.write(text)
    os.chmod(path, 0o600)


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--out', required=True)
    p.add_argument('--fleet', type=int, default=0, help='also enrol sensor-001..sensor-N')
    p.add_argument('devices', nargs='*')
    a = p.parse_args()
    os.makedirs(a.out, exist_ok=True)
    os.chmod(a.out, 0o700)
    master_path = os.path.join(a.out, 'master.secret')
    if os.path.exists(master_path):
        with open(master_path, 'r', encoding='ascii') as f:
            master = bytes.fromhex(f.read().strip())
    else:
        master = secrets.token_bytes(32)
        write_private(master_path, master.hex() + '\n')
    devices = list(a.devices) + ['sensor-%03d' % i for i in range(1, a.fleet + 1)]
    table = {}
    for dev in devices:
        key = derive(master, dev)
        table[dev] = key.hex()
        write_private(os.path.join(a.out, dev + '.key'), key.hex() + '\n')
    write_private(os.path.join(a.out, 'gateway_keys.json'), json.dumps(table, indent=1, sort_keys=True) + '\n')
    print(f'PROVISIONED {len(devices)} device keys in {a.out} (files mode 600)')


if __name__ == '__main__':
    main()
