#!/usr/bin/env python3
# Create a small infrastructure-mode WLAN with one AP and three stations.
# The stations share the VM filesystem and the AP's single radio. They are
# network namespaces associated over simulated 802.11, not separate machines.
# All three stations associate through ONE AP radio
# interface (ap1-wlan1). From OpenFlow's view they therefore share a single
# ingress port. Per-station policy must match the station MAC (dl_src), not
# an ingress port. See the companion response script sdwn_ar.py.

from mn_wifi.net import Mininet_wifi
from mn_wifi.node import OVSAP
from mn_wifi.cli import CLI
from mn_wifi.link import wmediumd
from mn_wifi.wmediumdConnector import interference
from mininet.node import RemoteController
from mininet.log import setLogLevel

def main():
    # Build explicitly so the controller, AP and associations are predictable.
    # wmediumd + interference gives a reproducible radio medium rather than
    # leaving propagation to the host's loopback behaviour.
    net = Mininet_wifi(controller=None, accessPoint=OVSAP,
    link=wmediumd, wmediumd_mode=interference)

    # POX runs in another VM terminal, on the root namespace's loopback address.
    # Start POX separately before launching this topology. Its controller
    # connection is independent of the simulated wireless links.
    c0 = net.addController('c0', controller=RemoteController,
    ip='127.0.0.1', port=6633)

    # Pin the AP identity and the OpenFlow version used by POX.
    # secure mode prevents an uncontrolled fallback to ordinary switching:
    # with no controller the AP installs NO flows (verified in OVS
    # vswitch.xml fail_mode), so forwarding is always POX-governed.
    # client_isolation=True (hostapd ap_isolate=1) forces ALL inter-station
    # frames up to the OpenFlow table, so the dl_src quarantine is the single
    # authoritative enforcement point for station-to-station traffic.
    ap1 = net.addAccessPoint('ap1', ssid='sdwn-lab', mode='g', channel='1',
    dpid='0000000000000001',
    protocols='OpenFlow10', failMode='secure',
    client_isolation=True,
    mac='02:00:00:00:00:10', position='50,50,0')

    # Fixed station MACs make the response policy explicit and reviewable.
    # sta1 = attacker, sta2 = SSH target, sta3 = unaffected comparison client.
    # Positions are a few metres from ap1 so all three stay in radio range.
    sta1 = net.addStation('sta1', ip='10.0.0.1/24',
    mac='00:00:00:00:00:01', position='40,50,0')
    sta2 = net.addStation('sta2', ip='10.0.0.2/24',
    mac='00:00:00:00:00:02', position='60,50,0')
    sta3 = net.addStation('sta3', ip='10.0.0.3/24',
    mac='00:00:00:00:00:03', position='50,60,0')

    # A gentle log-distance model; exp is low so 10 m stays well within range.
    net.setPropagationModel(model='logDistance', exp=3.0)

    # Build the virtual radios for the nodes defined above.
    net.configureNodes()

    # In infrastructure mode addLink(station, ap) sets up the 802.11
    # association; it does NOT create a wired OVS port. All three associations
    # share the ap1-wlan1 OpenFlow port.
    net.addLink(sta1, ap1)
    net.addLink(sta2, ap1)
    net.addLink(sta3, ap1)

    try:
        net.build()
        c0.start()
        # Connect the AP to the POX controller you started in Terminal A.
        ap1.start([c0])
        # Keep the network running while you use the Mininet-WiFi prompt.
        CLI(net)
    finally:
        # Also clean up the topology if the CLI exits through an exception.
        net.stop()
 
if __name__ == '__main__':
    setLogLevel('info')
    main()
