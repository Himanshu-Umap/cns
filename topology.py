#!/usr/bin/env python3
"""
Mininet Topology for SDN DDoS Detection System

Creates: h1 (attacker, 10.0.0.1) -- s1 (OVS) -- h2 (victim, 10.0.0.2)
Controller: Remote Ryu controller at 127.0.0.1:6653

Usage:
    sudo python3 topology.py
"""

from mininet.net import Mininet
from mininet.node import OVSSwitch, RemoteController
from mininet.cli import CLI
from mininet.log import setLogLevel
import sys


def create_topology():
    """Create the 2-host, 1-switch SDN topology."""

    print("=" * 60)
    print("  SDN DDoS Detection - Mininet Topology")
    print("=" * 60)

    # Create network with remote controller (Ryu)
    net = Mininet(
        switch=OVSSwitch,
        controller=RemoteController
    )

    # Add Ryu controller
    c0 = net.addController(
        'c0',
        controller=RemoteController,
        ip='127.0.0.1',
        port=6653
    )

    # Add switch (OpenFlow 1.3)
    s1 = net.addSwitch('s1', protocols='OpenFlow13')

    # Add hosts
    h1 = net.addHost('h1', ip='10.0.0.1/24')  # Attacker
    h2 = net.addHost('h2', ip='10.0.0.2/24')  # Victim

    # Add links
    net.addLink(h1, s1)
    net.addLink(h2, s1)

    # Start network
    net.start()

    print("\n[+] Network started successfully!")
    print(f"    h1 (Attacker): {h1.IP()}")
    print(f"    h2 (Victim):   {h2.IP()}")
    print(f"    Switch:        s1 (OpenFlow 1.3)")
    print(f"    Controller:    Ryu @ 127.0.0.1:6653")
    print("\n[*] Commands to try:")
    print("    h1 ping h2                        (normal traffic)")
    print("    h1 hping3 -S --flood -p 80 h2     (SYN flood attack)")
    print("    h1 hping3 --udp --flood -p 53 h2  (UDP flood attack)")
    print("    dpctl dump-flows                   (view flow rules)")
    print("    exit                               (shutdown)")
    print("-" * 60)

    # Drop into CLI
    CLI(net)

    # Cleanup
    net.stop()
    print("[+] Network stopped.")


if __name__ == '__main__':
    setLogLevel('info')
    create_topology()
