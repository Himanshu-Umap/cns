# SDN DDoS Detection System — Setup Guide

> **Platform**: Ubuntu 22.04 · Python 3.10 · Ryu 4.34 · Mininet  
> **Goal**: Detect and block DDoS attacks in real-time using an SDN controller and a trained Random Forest ML model.

---

## Architecture

```
 h1 (Attacker)
      │
   [s1 OVS Switch]  ←──── Ryu Controller (OpenFlow 1.3)
      │                         ↑ reads
 h2 (Victim)              cic_with_predictions.csv
                                ↑ writes
                          cic_to_ml.py  (ML prediction)
                                ↑ reads
                          cicflows.csv
                                ↑ writes
                    simple_flow_capture.py  (packet sniffer)
```

---

## Phase 1 — Install System Packages

```bash
sudo apt update && sudo apt upgrade -y
sudo apt install -y mininet openvswitch-switch python3 python3-pip \
    default-jdk hping3 iperf net-tools tcpdump
```

Start Open vSwitch:

```bash
sudo systemctl enable openvswitch-switch
sudo systemctl start openvswitch-switch
```

---

## Phase 2 — Install Python Packages

Run **all** of these in order (order matters):

```bash
# Core ML stack
pip3 install pandas scikit-learn joblib matplotlib seaborn

# Ryu SDN framework — pinned versions to fix Python 3.10 compatibility
pip3 install ryu
pip3 install dnspython==2.3.0 eventlet==0.35.2

# Patch Ryu's WSGI file (fixes ALREADY_HANDLED import error)
sed -i 's/from eventlet.wsgi import ALREADY_HANDLED/ALREADY_HANDLED = b""/' \
    ~/.local/lib/python3.10/site-packages/ryu/app/wsgi.py

# Packet capture
pip3 install scapy

# scipy + numpy — must be user-installed versions (not system) to be compatible
pip3 install --upgrade scipy
pip3 install --upgrade 'numpy>=2.0'
```

Verify:

```bash
ryu-manager --version     # should print: ryu-manager 4.34
python3 -c "import numpy, scipy, scapy; print('OK')"
```

---

## Phase 3 — Project Files

Ensure your project folder contains:

```
~/college/CNS-Project/
├── random_forest_model.pkl   ← trained model (from notebook)
├── scaler.pkl                ← fitted MinMaxScaler (from notebook)
├── sdn_ddos_controller.py    ← Ryu controller
├── topology.py               ← Mininet topology
├── cic_to_ml.py              ← ML prediction service
└── simple_flow_capture.py    ← packet sniffer (replaces CICFlowMeter)
```

---

## Phase 4 — Run the Demo (4 Terminals)

> ⚠️ **Always clean up before starting** to remove leftover network interfaces:
> ```bash
> sudo mn -c
> ```
> Note: this also kills any running `ryu-manager`, so run it *before* starting the terminals.

---

### Terminal 1 — Ryu Controller

```bash
cd ~/college/CNS-Project
ryu-manager sdn_ddos_controller.py
```

**Wait for:**
```
DDoS Mitigation Controller Started
[+] Prediction monitor started (polling cic_with_predictions.csv every 5s)
```

---

### Terminal 2 — Mininet Topology

```bash
cd ~/college/CNS-Project
sudo python3 topology.py
```

**Wait for** the `mininet>` prompt. Terminal 1 should show:
```
[+] Switch connected: dpid=1
[+] Table-miss flow entry installed
```

---

### Terminal 3 — Flow Capture (Packet Sniffer)

```bash
cd ~/college/CNS-Project
sudo python3 simple_flow_capture.py
```

**Wait for:**
```
[+] Interface : s1-eth1
[+] Output    : cicflows.csv
[+] Flush every 10s  |  Ctrl+C to stop
```

> This captures network packets from the Mininet switch interface and writes `cicflows.csv` every 10 seconds.

---

### Terminal 4 — ML Prediction Service

```bash
cd ~/college/CNS-Project
  python3 cic_to_ml.py
```

**Wait for:**
```
[+] Model loaded: random_forest_model.pkl
[+] Scaler loaded: scaler.pkl
[+] Model expects 32 features
[+] Polling cicflows.csv every 2s...
```

---

## Phase 5 — Test Normal Traffic

In **Terminal 2** (Mininet CLI):

```
mininet> h1 ping h2 -c 5
```

After ~10 seconds, **Terminal 3** shows:
```
[+] [HH:MM:SS] Wrote 5 flows → cicflows.csv
```

**Terminal 4** shows:
```
[Cycle 1] Flows: 5 | Benign: 5 | Attacks: 0
```

✅ Normal traffic passes through correctly.

---

## Phase 6 — Simulate a DDoS Attack

### SYN Flood

In **Terminal 2**:

```
mininet> h1 hping3 -S --flood -p 80 10.0.0.2
```

After ~10 seconds, **Terminal 4** shows:
```
[Cycle 3] Flows: 150 | Benign: 2 | Attacks: 148
  Attack types: {'Syn': 148}
```

**Terminal 1** shows:
```
[BLOCKED] 10.0.0.1 → 10.0.0.2 (Attack: Syn)
[+] DROP rule installed: 10.0.0.1 → 10.0.0.2 (timeout=300s)
```

### UDP Flood (alternative)

```
mininet> h1 hping3 --udp --flood -p 53 10.0.0.2
```

---

## Phase 7 — Verify Mitigation

Check that a DROP flow rule was installed on the switch:

```bash
sudo ovs-ofctl -O OpenFlow13 dump-flows s1
```

Expected line:
```
priority=100, ip, nw_src=10.0.0.1, nw_dst=10.0.0.2 actions=drop
```

Stop the attack (`Ctrl+C` in Terminal 2), then verify traffic is blocked:

```
mininet> h1 ping h2 -c 3
```

Pings should **fail** — the DROP rule is active. After 300 seconds (idle timeout) it expires and traffic resumes.

---

## Shutdown

```bash
# In Mininet CLI (Terminal 2):
mininet> exit

# Stop all other terminals with Ctrl+C

# Clean up Mininet state:
sudo mn -c
```

---

## Troubleshooting

| Problem | Fix |
|---|---|
| `collections.MutableMapping` error on `ryu-manager` | `pip3 install dnspython==2.3.0 eventlet==0.35.2` |
| `ALREADY_HANDLED` import error in Ryu | Run the `sed` patch in Phase 2 |
| `RTNETLINK answers: File exists` on `topology.py` | `sudo mn -c` then restart |
| `No module named 'numpy._core'` in `cic_to_ml.py` | `pip3 install --upgrade 'numpy>=2.0'` |
| `cicflows.csv` stays empty with CICFlowMeter pip package | Use `simple_flow_capture.py` instead (already included) |
| `No module named 'scapy'` under sudo | Scapy is installed in user packages; `simple_flow_capture.py` adds the path automatically via `sys.path.insert` |
| Interface `s1-eth1` not found | Start Mininet topology first (Terminal 2 must be running) |
| Port 6653 in use | `sudo fuser -k 6653/tcp` |

---

## Quick Command Reference

| Action | Command | Terminal |
|---|---|---|
| Clean up | `sudo mn -c` | Any |
| Start Ryu | `ryu-manager sdn_ddos_controller.py` | T1 |
| Start Mininet | `sudo python3 topology.py` | T2 |
| Start sniffer | `sudo python3 simple_flow_capture.py` | T3 |
| Start ML service | `python3 cic_to_ml.py` | T4 |
| Normal traffic | `h1 ping h2 -c 5` | T2 (Mininet CLI) |
| SYN flood attack | `h1 hping3 -S --flood -p 80 10.0.0.2` | T2 (Mininet CLI) |
| UDP flood attack | `h1 hping3 --udp --flood -p 53 10.0.0.2` | T2 (Mininet CLI) |
| Check flow rules | `sudo ovs-ofctl -O OpenFlow13 dump-flows s1` | Any |
