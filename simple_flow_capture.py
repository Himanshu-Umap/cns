#!/usr/bin/env python3
"""
Simple Flow Capture — scapy-based replacement for CICFlowMeter.

Captures packets on the Mininet switch interface, computes per-flow statistics
using the EXACT feature names the trained scaler/model expects, and writes
cicflows.csv every WRITE_INTERVAL seconds for cic_to_ml.py to consume.

Usage:
    sudo python3 simple_flow_capture.py

Required feature names (from scaler.pkl):
  Protocol, Flow Duration, Total Fwd Packets, Total Backward Packets,
  Fwd Packets Length Total, Fwd Packet Length Max, Fwd Packet Length Min,
  Fwd Packet Length Std, Bwd Packet Length Max, Bwd Packet Length Min,
  Flow Bytes/s, Flow Packets/s, Flow IAT Mean, Flow IAT Min,
  Bwd IAT Total, Bwd IAT Mean, Bwd IAT Min, Fwd PSH Flags,
  Fwd Header Length, Bwd Header Length, Bwd Packets/s,
  SYN Flag Count, ACK Flag Count, URG Flag Count, CWE Flag Count,
  Down/Up Ratio, Init Fwd Win Bytes, Init Bwd Win Bytes,
  Fwd Act Data Packets, Active Mean, Active Std, Idle Std
"""

import sys
# Make user-installed packages available when run with sudo.
# (~/.local resolves to /root under sudo, so hardcode the path.)
sys.path.insert(0, '/home/ansh/.local/lib/python3.10/site-packages')

from scapy.all import sniff, IP, TCP, UDP
import csv
import time
import math
import threading
from collections import defaultdict
import signal

# ── Config ────────────────────────────────────────────────────────────────────
OUTPUT_FILE    = 'cicflows.csv'
INTERFACE      = 's1-eth1'
WRITE_INTERVAL = 10   # seconds between CSV flushes

# ── Per-flow state ─────────────────────────────────────────────────────────────
_lock = threading.Lock()

def new_flow():
    return {
        # identity
        'src_ip': '', 'dst_ip': '',
        'src_port': 0, 'dst_port': 0,
        'protocol': 0,
        # fwd (src→dst) packet stats
        'fwd_pkts': 0,
        'fwd_bytes': [],       # list of pkt sizes
        'fwd_times': [],       # list of timestamps
        'fwd_psh': 0,
        'fwd_hdr_bytes': 0,
        'fwd_act_data': 0,     # packets with payload
        'fwd_win': -1,         # first window size seen
        # bwd (dst→src) packet stats
        'bwd_pkts': 0,
        'bwd_bytes': [],
        'bwd_times': [],
        'bwd_hdr_bytes': 0,
        'bwd_win': -1,
        # flags
        'syn': 0, 'ack': 0, 'urg': 0, 'cwe': 0,
        # flow times
        'start': None, 'end': None,
        'all_times': [],
    }

flows = defaultdict(new_flow)


def _std(lst):
    if len(lst) < 2:
        return 0.0
    mean = sum(lst) / len(lst)
    return math.sqrt(sum((x - mean) ** 2 for x in lst) / len(lst))


def packet_handler(pkt):
    if IP not in pkt:
        return

    src_ip  = pkt[IP].src
    dst_ip  = pkt[IP].dst
    proto   = pkt[IP].proto
    pkt_len = len(pkt)
    now     = time.time()

    src_port = dst_port = 0
    syn = ack = urg = cwe = psh = 0
    hdr_len = 20  # IP header default
    win = -1
    payload = 0

    if TCP in pkt:
        src_port = pkt[TCP].sport
        dst_port = pkt[TCP].dport
        flags    = int(pkt[TCP].flags)
        syn = 1 if flags & 0x002 else 0
        ack = 1 if flags & 0x010 else 0
        urg = 1 if flags & 0x020 else 0
        cwe = 1 if flags & 0x080 else 0
        psh = 1 if flags & 0x008 else 0
        hdr_len = pkt[TCP].dataofs * 4 + 20   # TCP hdr + IP hdr
        win = pkt[TCP].window
        payload = len(pkt[TCP].payload)
    elif UDP in pkt:
        src_port = pkt[UDP].sport
        dst_port = pkt[UDP].dport
        hdr_len = 8 + 20
        payload = len(pkt[UDP].payload)

    # Flow key: canonical direction (smaller tuple = forward)
    ep1 = (src_ip, src_port)
    ep2 = (dst_ip, dst_port)
    if ep1 <= ep2:
        key = (ep1, ep2)
        is_fwd = True
    else:
        key = (ep2, ep1)
        is_fwd = False

    with _lock:
        f = flows[key]
        if f['start'] is None:
            f['src_ip']   = src_ip
            f['dst_ip']   = dst_ip
            f['src_port'] = src_port
            f['dst_port'] = dst_port
            f['protocol'] = proto
            f['start']    = now
        f['end'] = now
        f['all_times'].append(now)

        if is_fwd:
            f['fwd_pkts']      += 1
            f['fwd_bytes'].append(pkt_len)
            f['fwd_times'].append(now)
            f['fwd_psh']       += psh
            f['fwd_hdr_bytes'] += hdr_len
            if payload > 0:
                f['fwd_act_data'] += 1
            if f['fwd_win'] == -1 and win != -1:
                f['fwd_win'] = win
        else:
            f['bwd_pkts']      += 1
            f['bwd_bytes'].append(pkt_len)
            f['bwd_times'].append(now)
            f['bwd_hdr_bytes'] += hdr_len
            if f['bwd_win'] == -1 and win != -1:
                f['bwd_win'] = win

        f['syn'] += syn
        f['ack'] += ack
        f['urg'] += urg
        f['cwe'] += cwe


# ── Exact feature names from scaler.pkl ────────────────────────────────────────
METADATA   = ['Source IP', 'Destination IP', 'Source Port', 'Destination Port']
FEATURES   = [
    'Protocol', 'Flow Duration', 'Total Fwd Packets', 'Total Backward Packets',
    'Fwd Packets Length Total', 'Fwd Packet Length Max', 'Fwd Packet Length Min',
    'Fwd Packet Length Std', 'Bwd Packet Length Max', 'Bwd Packet Length Min',
    'Flow Bytes/s', 'Flow Packets/s', 'Flow IAT Mean', 'Flow IAT Min',
    'Bwd IAT Total', 'Bwd IAT Mean', 'Bwd IAT Min',
    'Fwd PSH Flags', 'Fwd Header Length', 'Bwd Header Length', 'Bwd Packets/s',
    'SYN Flag Count', 'ACK Flag Count', 'URG Flag Count', 'CWE Flag Count',
    'Down/Up Ratio', 'Init Fwd Win Bytes', 'Init Bwd Win Bytes',
    'Fwd Act Data Packets', 'Active Mean', 'Active Std', 'Idle Std',
]
FIELDNAMES = METADATA + FEATURES


def _iats(times):
    """Inter-arrival times from a sorted list of timestamps (in µs)."""
    if len(times) < 2:
        return []
    return [(times[i] - times[i-1]) * 1e6 for i in range(1, len(times))]


def flow_to_row(f):
    dur   = max((f['end'] or 0) - (f['start'] or 0), 1e-6)
    total_bytes = sum(f['fwd_bytes']) + sum(f['bwd_bytes'])
    total_pkts  = f['fwd_pkts'] + f['bwd_pkts']

    # Fwd packet length stats
    fb = f['fwd_bytes']
    fwd_len_max  = max(fb) if fb else 0
    fwd_len_min  = min(fb) if fb else 0
    fwd_len_std  = _std(fb)
    fwd_len_tot  = sum(fb)

    # Bwd packet length stats
    bb = f['bwd_bytes']
    bwd_len_max  = max(bb) if bb else 0
    bwd_len_min  = min(bb) if bb else 0

    # Flow IAT
    all_t = sorted(f['all_times'])
    iats  = _iats(all_t)
    iat_mean = (sum(iats) / len(iats)) if iats else 0
    iat_min  = min(iats) if iats else 0

    # Bwd IAT
    bwd_t    = sorted(f['bwd_times'])
    bwd_iats = _iats(bwd_t)
    bwd_iat_total = sum(bwd_iats)
    bwd_iat_mean  = (bwd_iat_total / len(bwd_iats)) if bwd_iats else 0
    bwd_iat_min   = min(bwd_iats) if bwd_iats else 0

    # Rates
    bwd_pps = f['bwd_pkts'] / dur

    # Down/Up ratio
    down_up = (f['bwd_pkts'] / f['fwd_pkts']) if f['fwd_pkts'] > 0 else 0

    # Active/Idle (simplified — single "active" burst = whole flow duration)
    active_mean = dur * 1e6
    active_std  = 0.0
    idle_std    = 0.0

    return {
        'Source IP':            f['src_ip'],
        'Destination IP':       f['dst_ip'],
        'Source Port':          f['src_port'],
        'Destination Port':     f['dst_port'],
        'Protocol':             f['protocol'],
        'Flow Duration':        int(dur * 1e6),
        'Total Fwd Packets':    f['fwd_pkts'],
        'Total Backward Packets': f['bwd_pkts'],
        'Fwd Packets Length Total': fwd_len_tot,
        'Fwd Packet Length Max': fwd_len_max,
        'Fwd Packet Length Min': fwd_len_min,
        'Fwd Packet Length Std': round(fwd_len_std, 4),
        'Bwd Packet Length Max': bwd_len_max,
        'Bwd Packet Length Min': bwd_len_min,
        'Flow Bytes/s':         round(total_bytes / dur, 3),
        'Flow Packets/s':       round(total_pkts  / dur, 3),
        'Flow IAT Mean':        round(iat_mean, 3),
        'Flow IAT Min':         round(iat_min,  3),
        'Bwd IAT Total':        round(bwd_iat_total, 3),
        'Bwd IAT Mean':         round(bwd_iat_mean,  3),
        'Bwd IAT Min':          round(bwd_iat_min,   3),
        'Fwd PSH Flags':        f['fwd_psh'],
        'Fwd Header Length':    f['fwd_hdr_bytes'],
        'Bwd Header Length':    f['bwd_hdr_bytes'],
        'Bwd Packets/s':        round(bwd_pps, 3),
        'SYN Flag Count':       f['syn'],
        'ACK Flag Count':       f['ack'],
        'URG Flag Count':       f['urg'],
        'CWE Flag Count':       f['cwe'],
        'Down/Up Ratio':        round(down_up, 4),
        'Init Fwd Win Bytes':   f['fwd_win'] if f['fwd_win'] != -1 else 0,
        'Init Bwd Win Bytes':   f['bwd_win'] if f['bwd_win'] != -1 else 0,
        'Fwd Act Data Packets': f['fwd_act_data'],
        'Active Mean':          round(active_mean, 3),
        'Active Std':           active_std,
        'Idle Std':             idle_std,
    }


def write_flows():
    with _lock:
        if not flows:
            return
        snapshot = dict(flows)
        flows.clear()

    rows = [flow_to_row(f) for f in snapshot.values()]

    with open(OUTPUT_FILE, 'w', newline='') as fp:
        w = csv.DictWriter(fp, fieldnames=FIELDNAMES)
        w.writeheader()
        w.writerows(rows)

    print(f"[+] [{time.strftime('%H:%M:%S')}] Wrote {len(rows)} flows → {OUTPUT_FILE}")


def periodic_writer():
    while True:
        time.sleep(WRITE_INTERVAL)
        write_flows()


def signal_handler(sig, frame):
    print("\n[!] Stopping — writing final flows...")
    write_flows()
    sys.exit(0)


if __name__ == '__main__':
    signal.signal(signal.SIGINT, signal_handler)

    print("=" * 60)
    print("  Simple Flow Capture (Scapy-based)")
    print("=" * 60)
    print(f"[+] Interface : {INTERFACE}")
    print(f"[+] Output    : {OUTPUT_FILE}")
    print(f"[+] Flush every {WRITE_INTERVAL}s   |   Ctrl+C to stop")
    print(f"[+] Features  : {len(FEATURES)} (matches model)")
    print("-" * 60)

    t = threading.Thread(target=periodic_writer, daemon=True)
    t.start()

    try:
        sniff(iface=INTERFACE, prn=packet_handler, store=0)
    except PermissionError:
        print("[!] Need root. Run:  sudo python3 simple_flow_capture.py")
        sys.exit(1)
    except OSError as e:
        print(f"[!] Cannot open interface '{INTERFACE}': {e}")
        print("    Make sure Mininet topology is running first (Terminal 2).")
        sys.exit(1)
