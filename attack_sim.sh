#!/bin/bash
# ============================================================
# Attack Simulation Commands for DDoS Detection Demo
#
# Run these from INSIDE the Mininet CLI (Terminal 2)
# These are reference commands - copy/paste into mininet>
# ============================================================

echo "============================================================"
echo "  DDoS Attack Simulation - Reference Commands"
echo "============================================================"
echo ""
echo "Run these commands from the Mininet CLI (mininet> prompt):"
echo ""
echo "---- Normal Traffic (should be classified as Benign) ----"
echo "  h1 ping h2 -c 10"
echo "  h1 iperf -c 10.0.0.2 -t 10"
echo ""
echo "---- SYN Flood Attack ----"
echo "  h1 hping3 -S --flood -V -p 80 10.0.0.2"
echo ""
echo "---- UDP Flood Attack ----"
echo "  h1 hping3 --udp --flood -p 53 10.0.0.2"
echo ""
echo "---- Verify DROP Rules ----"
echo "  (Run in a separate terminal, not Mininet)"
echo "  sudo ovs-ofctl -O OpenFlow13 dump-flows s1"
echo ""
echo "---- Check if traffic is blocked ----"
echo "  h1 ping h2 -c 3"
echo "  (Should fail after DROP rule is installed)"
echo ""
echo "---- Reset (clear all flow rules) ----"
echo "  (Run in a separate terminal)"
echo "  sudo ovs-ofctl -O OpenFlow13 del-flows s1"
echo "============================================================"
