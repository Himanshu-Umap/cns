#!/usr/bin/env python3
"""
Ryu SDN Controller for DDoS Mitigation

Responsibilities:
  1. L2 learning-switch forwarding (basic connectivity)
  2. Read ML predictions from cic_with_predictions.csv
  3. Install OpenFlow DROP rules for detected attack flows

Usage:
    ryu-manager sdn_ddos_controller.py
"""

from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet, ethernet, ether_types, ipv4
from ryu.lib import hub

import pandas as pd
import os
import warnings

warnings.filterwarnings("ignore")

# ---- Configuration ----
PREDICTION_FILE = "cic_with_predictions.csv"
MONITOR_INTERVAL = 5       # seconds between checking predictions
DROP_PRIORITY = 100        # priority for DROP rules (higher = matched first)
IDLE_TIMEOUT = 300         # seconds before DROP rules expire
BENIGN_LABEL = 0           # prediction value for benign traffic


class DDoSMitigationController(app_manager.RyuApp):
    """
    Ryu application that:
      - Forwards packets using L2 MAC learning
      - Monitors ML prediction file every 5 seconds
      - Installs OpenFlow DROP rules for attack flows
    """

    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)

        # MAC address table: {dpid: {mac: port}}
        self.mac_to_port = {}

        # Set of already-blocked (src_ip, dst_ip) pairs
        self.blocked_flows = set()

        # Track the datapath (switch) reference
        self.datapath = None

        # Start the prediction monitoring thread
        self.monitor_thread = hub.spawn(self._monitor_predictions)

        self.logger.info("=" * 60)
        self.logger.info("  DDoS Mitigation Controller Started")
        self.logger.info("=" * 60)

    # ========================================
    # OpenFlow Setup
    # ========================================

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        """
        Called when a switch connects.
        Installs a default table-miss flow entry that sends
        unmatched packets to the controller.
        """
        datapath = ev.msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        self.datapath = datapath
        self.logger.info("[+] Switch connected: dpid=%s", datapath.id)

        # Install table-miss flow entry (priority 0)
        # This sends all unmatched packets to the controller
        match = parser.OFPMatch()
        actions = [parser.OFPActionOutput(
            ofproto.OFPP_CONTROLLER,
            ofproto.OFPCML_NO_BUFFER
        )]
        self._add_flow(datapath, 0, match, actions)
        self.logger.info("[+] Table-miss flow entry installed")

    # ========================================
    # L2 Learning Switch
    # ========================================

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev):
        """
        Handle incoming packets:
          1. Learn the source MAC -> port mapping
          2. If destination MAC is known, forward to that port
          3. Otherwise, flood to all ports
        """
        msg = ev.msg
        datapath = msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        in_port = msg.match['in_port']

        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocols(ethernet.ethernet)[0]

        # Ignore LLDP packets
        if eth.ethertype == ether_types.ETH_TYPE_LLDP:
            return

        dst = eth.dst
        src = eth.src
        dpid = datapath.id

        # Initialize MAC table for this switch
        self.mac_to_port.setdefault(dpid, {})

        # Learn source MAC
        self.mac_to_port[dpid][src] = in_port

        # Determine output port
        if dst in self.mac_to_port[dpid]:
            out_port = self.mac_to_port[dpid][dst]
        else:
            out_port = ofproto.OFPP_FLOOD

        actions = [parser.OFPActionOutput(out_port)]

        # Install a flow rule to avoid future packet-ins for this pair
        if out_port != ofproto.OFPP_FLOOD:
            match = parser.OFPMatch(
                in_port=in_port, eth_dst=dst, eth_src=src
            )
            self._add_flow(datapath, 1, match, actions)

        # Send the packet out
        data = None
        if msg.buffer_id == ofproto.OFP_NO_BUFFER:
            data = msg.data

        out = parser.OFPPacketOut(
            datapath=datapath,
            buffer_id=msg.buffer_id,
            in_port=in_port,
            actions=actions,
            data=data
        )
        datapath.send_msg(out)

    # ========================================
    # Prediction Monitoring & Mitigation
    # ========================================

    def _monitor_predictions(self):
        """
        Background thread: reads the ML prediction file every
        MONITOR_INTERVAL seconds and blocks attack flows.
        """
        self.logger.info(
            "[+] Prediction monitor started "
            "(polling %s every %ds)", PREDICTION_FILE, MONITOR_INTERVAL
        )

        while True:
            hub.sleep(MONITOR_INTERVAL)

            # Wait until a switch is connected
            if self.datapath is None:
                continue

            # Wait until prediction file exists
            if not os.path.exists(PREDICTION_FILE):
                continue

            try:
                df = pd.read_csv(PREDICTION_FILE)
            except Exception as e:
                self.logger.warning("[!] Error reading predictions: %s", e)
                continue

            if len(df) == 0:
                continue

            # Check for prediction column
            if 'prediction' not in df.columns:
                continue

            # Filter for attack flows (prediction != Benign)
            attacks = df[df['prediction'] != BENIGN_LABEL]

            if len(attacks) == 0:
                continue

            self.logger.info(
                "[!] Detected %d attack flow(s)", len(attacks)
            )

            # Identify source and destination IP columns
            src_col = None
            dst_col = None
            for col in df.columns:
                col_lower = col.lower().strip()
                if col_lower in ['source ip', 'src ip', 'src_ip', 'flow id']:
                    if src_col is None:
                        src_col = col
                elif col_lower in ['destination ip', 'dst ip', 'dst_ip']:
                    dst_col = col

            if src_col is None or dst_col is None:
                self.logger.warning(
                    "[!] Cannot find IP columns in prediction file. "
                    "Columns: %s", list(df.columns)
                )
                continue

            # Install DROP rules for each new attack flow
            for _, row in attacks.iterrows():
                src_ip = str(row[src_col]).strip()
                dst_ip = str(row[dst_col]).strip()
                flow_pair = (src_ip, dst_ip)

                # Skip if already blocked
                if flow_pair in self.blocked_flows:
                    continue

                # Get attack type label
                attack_label = row.get('prediction_label', 'Unknown')

                # Install DROP rule on the switch
                self._install_drop_rule(src_ip, dst_ip)
                self.blocked_flows.add(flow_pair)

                self.logger.warning(
                    "[BLOCKED] %s -> %s (Attack: %s)",
                    src_ip, dst_ip, attack_label
                )

    def _install_drop_rule(self, src_ip, dst_ip):
        """
        Install an OpenFlow DROP rule on the switch to block
        traffic from src_ip to dst_ip.

        Match:   eth_type=0x0800 (IPv4), ipv4_src, ipv4_dst
        Action:  [] (empty = DROP)
        Priority: 100 (overrides default forwarding)
        Timeout: 300 seconds idle
        """
        datapath = self.datapath
        parser = datapath.ofproto_parser

        # Match on IPv4 source and destination
        match = parser.OFPMatch(
            eth_type=0x0800,        # IPv4
            ipv4_src=src_ip,
            ipv4_dst=dst_ip
        )

        # Empty action list = DROP the packet
        actions = []

        self._add_flow(
            datapath,
            DROP_PRIORITY,
            match,
            actions,
            idle_timeout=IDLE_TIMEOUT
        )

        self.logger.info(
            "[+] DROP rule installed: %s -> %s (timeout=%ds)",
            src_ip, dst_ip, IDLE_TIMEOUT
        )

    # ========================================
    # Utility
    # ========================================

    def _add_flow(self, datapath, priority, match, actions,
                  idle_timeout=0, hard_timeout=0):
        """Install a flow entry on the switch."""
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        inst = [parser.OFPInstructionActions(
            ofproto.OFPIT_APPLY_ACTIONS, actions
        )]

        mod = parser.OFPFlowMod(
            datapath=datapath,
            priority=priority,
            match=match,
            instructions=inst,
            idle_timeout=idle_timeout,
            hard_timeout=hard_timeout
        )

        datapath.send_msg(mod)
