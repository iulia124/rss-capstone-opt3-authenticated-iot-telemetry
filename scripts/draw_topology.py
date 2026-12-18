#!/usr/bin/env python3
"""Draws the Option 3 topology figure (report/fig_topology.png)."""
import sys
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch

out = sys.argv[1]
fig, ax = plt.subplots(figsize=(7.2, 3.6))
ax.set_xlim(0, 100); ax.set_ylim(0, 52); ax.axis('off')
def box(x, y, w, h, text, fc):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle='round,pad=0.6', fc=fc, ec='#333', lw=1))
    ax.text(x + w / 2, y + h / 2, text, ha='center', va='center', fontsize=8)
box(40, 36, 20, 10, 'ap1  (OVSAP, standalone)\nSSID RSS-CAP-IOT, ch 1, open\nBSSID 02:00:00:00:03:00', '#f2f2f2')
box(2, 4, 28, 14, 'sta1  10.0.0.1\nsensor-A\niot_sender_hmac.py\nkey: sensor-A.key', '#dbe9f6')
box(36, 4, 28, 14, 'sta2  10.0.0.2\nGATEWAY  UDP 56830\niot_gateway_hmac.py\ntcpdump on sta2-wlan0', '#fde2d2')
box(70, 4, 28, 14, 'sta3  10.0.0.3\nsensor-B (sensor-B.key)\n+ test_vectors.py\n(attacker role)', '#dbe9f6')
for x in (16, 50, 84):
    ax.annotate('', xy=(50, 35.4), xytext=(x, 18.8),
                arrowprops=dict(arrowstyle='-', ls='--', color='#555'))
ax.text(50, 27, 'simulated 802.11g (mac80211_hwsim), logDistance exp=3', ha='center', fontsize=7.5,
        style='italic', bbox=dict(fc='white', ec='none'))
ax.text(50, 0.3, 'Mininet-WiFi on Ubuntu 24.04.5 VM - topology_opt3.py (copy of Session 4 topology_open.py + sta3)',
        ha='center', fontsize=7)
fig.tight_layout(); fig.savefig(out, dpi=160)
