#!/usr/bin/env python3
"""
Radio Systems Security - Capstone Option 3: Authenticated IoT telemetry.

Topology (copy of the Session 4 open topology, plus a third station; the AP is
standalone because POX is not installed on this VM - see the report):

    ap1  : OVS access point, SSID "RSS-CAP-IOT", channel 1, open, standalone
    sta1 : 10.0.0.1  sensor-A  (real sensor)
    sta2 : 10.0.0.2  gateway   (iot_gateway_hmac.py, capture point)
    sta3 : 10.0.0.3  sensor-B  (real sensor) and test-vector attacker

Modes:
    --run   start the WLAN, run every measurement phase, save evidence, stop
    --cli   start the WLAN and open the mininet-wifi> prompt (demo video)

Start with:
    sudo env PYTHONPATH=/opt/mininet-wifi "$HOME/mininet-wifi-venv/bin/python" \
        ~/RSS/Capstone_Opt3/topology_opt3.py --run
"""
import argparse
import datetime
import json
import os
import shutil
import signal
import subprocess
import sys
import time

from mn_wifi.net import Mininet_wifi
from mn_wifi.cli import CLI
from mininet.log import setLogLevel, info

sys.path.insert(0, "/opt/rss-session4/scripts")
import wlan_health  # noqa: E402  (Session 4 start-up check)

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.join(HERE, "scripts")
KEYS = os.path.join(HERE, "keys", "lab")
PY = "/usr/bin/python3"
SSID = "RSS-CAP-IOT"
CHANNEL = 1
PORT = 56830
REPS = 3          # overhead repetitions per mode
COUNT = 100       # messages per sensor per repetition (sender limit is 100)
INTERVAL = 0.05   # seconds between messages

RUN_DIR = None
CMDLOG = None


def utc():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def log(text):
    line = "%s %s" % (utc(), text)
    info("*** %s\n" % line)
    CMDLOG.write(line + "\n")
    CMDLOG.flush()


def ev(name):
    return os.path.join(RUN_DIR, name)


def host_cmd(argv, out_name):
    log("HOST $ " + " ".join(argv))
    r = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    with open(ev(out_name), "a", encoding="utf-8") as f:
        f.write("$ %s\n%s\n" % (" ".join(argv), r.stdout))
    return r


def node_run(node, argv, out_name):
    """Run a command inside a station namespace and wait for it."""
    log("%s $ %s" % (node.name, " ".join(argv)))
    with open(ev(out_name), "a", encoding="utf-8") as out:
        p = node.popen(argv, stdout=out, stderr=subprocess.STDOUT)
        p.wait()
    return p.returncode


def node_start(node, argv, out_name):
    log("%s $ %s &" % (node.name, " ".join(argv)))
    out = open(ev(out_name), "a", encoding="utf-8")
    return node.popen(argv, stdout=out, stderr=subprocess.STDOUT), out


def stop(proc_out, sig=signal.SIGTERM):
    proc, out = proc_out
    proc.send_signal(sig)
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
    out.close()


def gateway(sta2, mode, logname, state=None, rejects=None, outname="gateway.out"):
    argv = [PY, "-u", os.path.join(SCRIPTS, "iot_gateway_hmac.py"), "--bind", "10.0.0.2",
            "--port", str(PORT), "--mode", mode, "--log", ev(logname)]
    if mode == "hmac":
        argv += ["--keys", os.path.join(KEYS, "gateway_keys.json")]
    if state:
        argv += ["--state", ev(state)]
    if rejects:
        argv += ["--reject-log", ev(rejects)]
    g = node_start(sta2, argv, outname)
    time.sleep(1.5)
    return g


def sender(node, device, mode, count, interval, seq_state=None, temp=23.0):
    argv = [PY, os.path.join(SCRIPTS, "iot_sender_hmac.py"), "--device", device,
            "--target", "10.0.0.2", "--port", str(PORT), "--count", str(count),
            "--interval", str(interval), "--mode", mode, "--temp", str(temp)]
    if mode == "hmac":
        argv += ["--key-file", os.path.join(KEYS, device + ".key")]
    if seq_state:
        argv += ["--seq-state", ev(seq_state)]
    return argv


def phase_overhead(sta1, sta2, sta3):
    log("PHASE 1 overhead: %d reps x {plain,hmac} x 2 sensors x %d msgs @ %.2fs" % (REPS, COUNT, INTERVAL))
    for rep in range(1, REPS + 1):
        for mode in ("plain", "hmac"):
            pcap = ev("overhead_%s_rep%d.pcap" % (mode, rep))
            tcp = node_start(sta2, ["tcpdump", "-i", "sta2-wlan0", "-n", "-Z", "root", "-w", pcap,
                                    "udp port %d" % PORT], "tcpdump.out")
            g = gateway(sta2, mode, "overhead_%s.jsonl" % mode, outname="gateway_overhead.out")
            a = node_start(sta1, sender(sta1, "sensor-A", mode, COUNT, INTERVAL), "senders_overhead.out")
            b = node_start(sta3, sender(sta3, "sensor-B", mode, COUNT, INTERVAL), "senders_overhead.out")
            a[0].wait(); b[0].wait(); a[1].close(); b[1].close()
            time.sleep(1.5)
            stop(g, signal.SIGINT)
            time.sleep(0.5)
            stop(tcp, signal.SIGINT)


def phase_vectors(sta1, sta2, sta3):
    log("PHASE 2 test vectors (valid traffic from two sensors + attacks from sta3)")
    g = gateway(sta2, "hmac", "vectors_gateway.jsonl", state="vectors_state.json",
                rejects="rejections.jsonl", outname="gateway_vectors.out")
    a = node_start(sta1, sender(sta1, "sensor-A", "hmac", 10, 0.2, seq_state="vectors_A.seq"), "senders_vectors.out")
    b = node_start(sta3, sender(sta3, "sensor-B", "hmac", 10, 0.2, seq_state="vectors_B.seq", temp=22.0), "senders_vectors.out")
    a[0].wait(); b[0].wait(); a[1].close(); b[1].close()
    time.sleep(1)
    rc = node_run(sta3, [PY, "-u", os.path.join(SCRIPTS, "test_vectors.py"), "--target", "10.0.0.2",
                         "--port", str(PORT), "--keys", KEYS, "--log", ev("vectors_gateway.jsonl"),
                         "--next-a", "11", "--next-b", "11", "--out", ev("test_vectors.json")],
                  "test_vectors_output.txt")
    log("test_vectors.py exit code %d" % rc)
    stop(g, signal.SIGINT)


def phase_reboot(sta1, sta2):
    log("PHASE 3 sensor reboot (counter restart) and gateway restart")
    st = "reboot_state.json"
    g = gateway(sta2, "hmac", "reboot_gateway.jsonl", state=st, rejects="reboot_rejections.jsonl",
                outname="gateway_reboot.out")
    out = "reboot_senders.out"
    log("R1 boot 1: sensor-A with persistent counter, 5 msgs (expect seq 1..5 accepted)")
    node_run(sta1, sender(sta1, "sensor-A", "hmac", 5, 0.2, seq_state="reboot_A.seq"), out)
    log("R2 reboot WITHOUT persistent counter: seq restarts at 1 (expect 5 rejected)")
    node_run(sta1, sender(sta1, "sensor-A", "hmac", 5, 0.2), out)
    log("R3 reboot WITH persistent counter (expect seq 6..10 accepted)")
    node_run(sta1, sender(sta1, "sensor-A", "hmac", 5, 0.2, seq_state="reboot_A.seq"), out)
    time.sleep(1)
    log("R4 gateway restart, state reloaded from %s" % st)
    stop(g, signal.SIGINT)
    g = gateway(sta2, "hmac", "reboot_gateway.jsonl", state=st, rejects="reboot_rejections.jsonl",
                outname="gateway_reboot.out")
    log("R5 after gateway restart, sensor without counter again (expect 3 rejected)")
    node_run(sta1, sender(sta1, "sensor-A", "hmac", 3, 0.2), out)
    log("R6 after gateway restart, persistent counter (expect seq 11..13 accepted)")
    node_run(sta1, sender(sta1, "sensor-A", "hmac", 3, 0.2, seq_state="reboot_A.seq"), out)
    time.sleep(1)
    stop(g, signal.SIGINT)


def versions():
    cmds = [["lsb_release", "-d"], ["uname", "-r"], [PY, "-V"], ["hostapd", "-v"],
            ["ovs-vsctl", "--version"], ["iw", "--version"], ["tcpdump", "--version"],
            ["git", "-C", "/opt/mininet-wifi", "log", "-1", "--format=mininet-wifi commit %h %cd"],
            [sys.executable, "-c", "import mininet,mn_wifi; print('mininet', mininet.__version__ if hasattr(mininet,'__version__') else '?')"],
            ["sh", "-c", "command -v suricata && suricata -V || echo 'suricata: not installed (not needed for Option 3 core tasks)'"],
            ["sh", "-c", "ls /var/ossec/bin/wazuh-control 2>/dev/null || echo 'wazuh: not installed on this VM'"]]
    for c in cmds:
        host_cmd(c, "versions.txt")
    r = subprocess.run([sys.executable, "-m", "pip", "show", "mininet"], stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, text=True)
    with open(ev("versions.txt"), "a") as f:
        f.write("$ pip show mininet (venv)\n" + r.stdout + "\n")


def topology(mode):
    wlan_health.begin()
    net = Mininet_wifi()
    info("*** Creating access point and stations\n")
    ap1 = net.addAccessPoint("ap1", ssid=SSID, mode="g", channel=str(CHANNEL),
                             failMode="standalone", position="50,50,0")
    sta1 = net.addStation("sta1", ip="10.0.0.1/8", mac="00:00:00:00:00:01", position="40,50,0")
    sta2 = net.addStation("sta2", ip="10.0.0.2/8", mac="00:00:00:00:00:02", position="60,50,0")
    sta3 = net.addStation("sta3", ip="10.0.0.3/8", mac="00:00:00:00:00:03", position="50,60,0")
    net.setPropagationModel(model="logDistance", exp=3)
    net.configureWifiNodes()
    net.build()
    ap1.start([])
    usable = wlan_health.verify(ap1, [sta1, sta2, sta3], SSID, channel=CHANNEL)
    rc = 0
    try:
        if mode == "cli":
            info("*** sta1=sensor-A 10.0.0.1  sta2=gateway 10.0.0.2  sta3=sensor-B 10.0.0.3\n")
            CLI(net)
        else:
            if usable is False:
                log("WLAN CHECK FAILED - measurements skipped")
                rc = 1
            else:
                for s in (sta1, sta3):
                    node_run(s, ["ping", "-c", "3", "10.0.0.2"], "ping.txt")
                node_run(sta2, ["iw", "dev", "sta2-wlan0", "link"], "wlan_link.txt")
                node_run(sta1, ["iw", "dev", "sta1-wlan0", "link"], "wlan_link.txt")
                node_run(sta3, ["iw", "dev", "sta3-wlan0", "link"], "wlan_link.txt")
                phase_overhead(sta1, sta2, sta3)
                phase_vectors(sta1, sta2, sta3)
                phase_reboot(sta1, sta2)
    finally:
        info("*** Stopping network\n")
        net.stop()
    return rc


def main():
    global RUN_DIR, CMDLOG
    ap = argparse.ArgumentParser(description="Capstone Option 3 topology and measurement run")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--run", action="store_true")
    g.add_argument("--cli", action="store_true")
    args = ap.parse_args()
    if os.geteuid() != 0:
        sys.exit("STOP: run with sudo (see the docstring)")
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    RUN_DIR = os.path.join(HERE, "evidence", ("run_" if args.run else "cli_") + stamp)
    os.makedirs(RUN_DIR)
    CMDLOG = open(ev("commands_utc.log"), "a", encoding="utf-8")
    setLogLevel("info")
    log("RUN DIR %s" % RUN_DIR)
    if not os.path.exists(os.path.join(KEYS, "gateway_keys.json")):
        host_cmd([PY, os.path.join(SCRIPTS, "provision_keys.py"), "--out", KEYS, "sensor-A", "sensor-B"],
                 "provision.txt")
    host_cmd(["ls", "-l", KEYS], "provision.txt")
    if args.run:
        versions()
        fleet = os.path.join(HERE, "keys", "fleet100")
        t0 = time.perf_counter()
        host_cmd([PY, os.path.join(SCRIPTS, "provision_keys.py"), "--out", fleet, "--fleet", "100"],
                 "provision_fleet100.txt")
        with open(ev("provision_fleet100.txt"), "a") as f:
            f.write("elapsed_s %.3f\n" % (time.perf_counter() - t0))
            f.write("gateway_table_bytes %d\n" % os.path.getsize(os.path.join(fleet, "gateway_keys.json")))
        host_cmd([PY, os.path.join(SCRIPTS, "bench_verify.py"), "-n", "20000", "--out", ev("bench_verify.json")],
                 "bench_verify.txt")
    rc = topology("cli" if args.cli else "run")
    log("FINISHED rc=%d" % rc)
    CMDLOG.close()
    uid, gid = int(os.environ.get("SUDO_UID", 0)), int(os.environ.get("SUDO_GID", 0))
    if uid:
        for top in (RUN_DIR, os.path.join(HERE, "keys")):
            os.chown(top, uid, gid)
            for root, dirs, files in os.walk(top):
                for n in dirs + files:
                    os.chown(os.path.join(root, n), uid, gid)
    print("EVIDENCE IN", RUN_DIR)
    return rc


if __name__ == "__main__":
    sys.exit(main())
