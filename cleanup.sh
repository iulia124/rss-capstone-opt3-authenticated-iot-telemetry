#!/usr/bin/env bash
# Capstone Option 3 - clean-up and clean-up proof.
# Run AFTER the topology has exited:  sudo bash ~/RSS/Capstone_Opt3/cleanup.sh
set -u
if [ "$(id -u)" -ne 0 ]; then echo 'STOP: run with sudo.' >&2; exit 1; fi
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="$HERE/evidence/cleanup_proof_$(date -u +%Y%m%dT%H%M%SZ).txt"
{
  echo "=== clean-up started $(date -u +%FT%TZ)"
  pkill -f iot_gateway_hmac.py && echo 'stopped leftover gateway' || echo 'no gateway process'
  pkill -f iot_sender_hmac.py && echo 'stopped leftover sender' || echo 'no sender process'
  pkill -f 'tcpdump -i sta2-wlan0' && echo 'stopped leftover tcpdump' || echo 'no tcpdump process'
  echo '=== sudo mn -c'
  mn -c 2>&1 | tail -n 5
  echo '=== proof (each line should show 0 or be empty)'
  echo "hostapd processes:        $(pgrep -c hostapd)"
  echo "wpa_supplicant processes: $(pgrep -c wpa_supplicant)"
  echo "gateway/sender processes: $(pgrep -fc 'iot_(gateway|sender)_hmac.py')"
  echo "tcpdump processes:        $(pgrep -c tcpdump)"
  echo "station/AP interfaces:    $(ip -o link | grep -cE 'sta[0-9]-wlan|ap1-wlan')"
  echo "hwsim radios loaded:      $(lsmod | grep -c '^mac80211_hwsim')"
  echo '--- ovs-vsctl show'
  ovs-vsctl show
  echo '--- network namespaces'
  ip netns list
  echo "=== clean-up finished $(date -u +%FT%TZ)"
} 2>&1 | tee "$OUT"
[ -n "${SUDO_UID:-}" ] && chown "$SUDO_UID:$SUDO_GID" "$OUT"
echo "PROOF SAVED: $OUT"
