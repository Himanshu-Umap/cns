#!/usr/bin/env python3
"""
Simple flow capture script as a workaround for CICFlowMeter issues.
Captures packets and creates a simplified CSV with basic flow statistics.
"""

from scapy.all import sniff, IP, TCP, UDP
import csv
import time
from collections import defaultdict
import signal
import sys

flows = defaultdict(lambda: {
    'packets': 0,
    'bytes': 0,
    'start_time': None,
    'last_time': None,
    'src_ip': '',
    'dst_ip': '',
    'src_port': 0,
    'dst_port': 0,
    'protocol': 0,
    'syn_count': 0,
    'flags': set()
})

output_file = 'cicflows.csv'
interface = 's1-eth1'

def packet_handler(pkt):
    """Process each captured packet"""
    if IP in pkt:
        src_ip = pkt[IP].src
        dst_ip = pkt[IP].dst
        protocol = pkt[IP].proto
        
        src_port = 0
        dst_port = 0
        flags = ""
        
        if TCP in pkt:
            src_port = pkt[TCP].sport
            dst_port = pkt[TCP].dport
            flags = str(pkt[TCP].flags)
            
        elif UDP in pkt:
            src_port = pkt[UDP].sport
            dst_port = pkt[UDP].dport
        
        # Create flow key (bidirectional)
        flow_key = tuple(sorted([(src_ip, src_port), (dst_ip, dst_port)]))
        
        flow = flows[flow_key]
        flow['packets'] += 1
        flow['bytes'] += len(pkt)
        flow['src_ip'] = src_ip
        flow['dst_ip'] = dst_ip
        flow['src_port'] = src_port
        flow['dst_port'] = dst_port
        flow['protocol'] = protocol
        
        if TCP in pkt and 'S' in flags:
            flow['syn_count'] += 1
        
        if flow['start_time'] is None:
            flow['start_time'] = time.time()
        flow['last_time'] = time.time()
        
        flow['flags'].add(flags)

def write_flows():
    """Write flows to CSV"""
    print(f"[+] Writing {len(flows)} flows to {output_file}")
    
    with open(output_file, 'w', newline='') as f:
        # Create minimal feature set for ML model
        fieldnames = [
            'Source IP', 'Destination IP', 'Source Port', 'Destination Port',
            'Protocol', 'Flow Duration', 'Total Fwd Packets', 'Total Backward Packets',
            'Total Length of Fwd Packets', 'Total Length of Bwd Packets',
            'Fwd Packet Length Max', 'Fwd Packet Length Min', 'Fwd Packet Length Mean',
            'Bwd Packet Length Max', 'Bwd Packet Length Min', 'Bwd Packet Length Mean',
            'Flow Bytes/s', 'Flow Packets/s', 'Flow IAT Mean', 'Flow IAT Std',
            'Fwd IAT Total', 'Fwd IAT Mean', 'Fwd IAT Std', 'Fwd IAT Max', 'Fwd IAT Min',
            'Bwd IAT Total', 'Bwd IAT Mean', 'Bwd IAT Std', 'Bwd IAT Max', 'Bwd IAT Min',
            'SYN Flag Count', 'ACK Flag Count'
        ]
        
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        
        for flow_key, flow in flows.items():
            duration = flow['last_time'] - flow['start_time'] if flow['start_time'] else 0
            duration = max(duration, 0.000001)  # Avoid division by zero
            
            row = {
                'Source IP': flow['src_ip'],
                'Destination IP': flow['dst_ip'],
                'Source Port': flow['src_port'],
                'Destination Port': flow['dst_port'],
                'Protocol': flow['protocol'],
                'Flow Duration': int(duration * 1000000),  # microseconds
                'Total Fwd Packets': flow['packets'],
                'Total Backward Packets': 0,
                'Total Length of Fwd Packets': flow['bytes'],
                'Total Length of Bwd Packets': 0,
                'Fwd Packet Length Max': flow['bytes'] // max(flow['packets'], 1),
                'Fwd Packet Length Min': flow['bytes'] // max(flow['packets'], 1),
                'Fwd Packet Length Mean': flow['bytes'] / max(flow['packets'], 1),
                'Bwd Packet Length Max': 0,
                'Bwd Packet Length Min': 0,
                'Bwd Packet Length Mean': 0,
                'Flow Bytes/s': flow['bytes'] / duration,
                'Flow Packets/s': flow['packets'] / duration,
                'Flow IAT Mean': duration / max(flow['packets'], 1) * 1000000,
                'Flow IAT Std': 0,
                'Fwd IAT Total': duration * 1000000,
                'Fwd IAT Mean': duration / max(flow['packets'], 1) * 1000000,
                'Fwd IAT Std': 0,
                'Fwd IAT Max': duration * 1000000,
                'Fwd IAT Min': 0,
                'Bwd IAT Total': 0,
                'Bwd IAT Mean': 0,
                'Bwd IAT Std': 0,
                'Bwd IAT Max': 0,
                'Bwd IAT Min': 0,
                'SYN Flag Count': flow['syn_count'],
                'ACK Flag Count': 0
            }
            writer.writerow(row)
    
    print(f"[+] Wrote {len(flows)} flows")
    flows.clear()

def signal_handler(sig, frame):
    """Handle Ctrl+C"""
    print("\n[!] Stopping capture...")
    write_flows()
    sys.exit(0)

if __name__ == '__main__':
    signal.signal(signal.SIGINT, signal_handler)
    
    print("=" * 60)
    print("  Simple Flow Capture (CICFlowMeter Alternative)")
    print("=" * 60)
    print(f"[+] Capturing on interface: {interface}")
    print(f"[+] Output file: {output_file}")
    print(f"[+] Press Ctrl+C to stop and write flows")
    print("-" * 60)
    
    # Write flows every 10 seconds
    def periodic_write(pkt):
        packet_handler(pkt)
        if len(flows) > 0 and time.time() % 10 < 0.1:
            write_flows()
    
    try:
        sniff(iface=interface, prn=periodic_write, store=0)
    except PermissionError:
        print("[!] Error: Need root privileges. Run with sudo")
        sys.exit(1)
