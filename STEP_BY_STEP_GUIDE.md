# Step-by-Step Guide: SDN DDoS Detection System

> Complete setup and demo guide for Ubuntu 22.04

---

## Phase 1: Install Dependencies

### 1.1 — System packages

```bash
sudo apt update && sudo apt upgrade -y
sudo apt install -y mininet openvswitch-switch python3 python3-pip \
    default-jdk hping3 iperf net-tools tcpdump
```

### 1.2 — Start Open vSwitch

```bash
sudo systemctl enable openvswitch-switch
sudo systemctl start openvswitch-switch
```

### 1.3 — Install Python packages

```bash
pip3 install pandas numpy scikit-learn xgboost joblib matplotlib seaborn
```

### 1.4 — Install Ryu (with dependency fixes)

```bash
pip3 install ryu
pip3 install dnspython==2.6.1 eventlet==0.35.2

# Patch Ryu's WSGI compatibility issue
sed -i 's/from eventlet.wsgi import ALREADY_HANDLED/ALREADY_HANDLED = b""/' \
    ~/.local/lib/python3.10/site-packages/ryu/app/wsgi.py
```

### 1.5 — Install CICFlowMeter

```bash
pip3 install cicflowmeter
```

### 1.6 — Verify installations

```bash
mn --version
ryu-manager --version
python3 --version
java -version
```

---

## Phase 2: Dataset & Model Training ✅ (Already Done)

The model has been trained in the Jupyter notebook:

| What | Result |
|------|--------|
| Dataset | CICDDoS2019 (88 features → 32 after selection) |
| Best Model | Random Forest — **99.33% accuracy** |
| Classes | Benign, LDAP, MSSQL, NetBIOS, Syn, UDP, UDPLag |

**Exported files (must be in project folder):**
- `random_forest_model.pkl` — trained model
- `scaler.pkl` — fitted MinMaxScaler

### Export scaler (if missing)

Add this cell to the end of the notebook and run:

```python
import pickle
with open('scaler.pkl', 'wb') as f:
    pickle.dump(scaler, f)
print(f"✅ scaler.pkl saved! Features: {scaler.n_features_in_}")
```

---

## Phase 3: Project Files

Ensure all these files are in `~/CNS-Project/`:

```
~/CNS-Project/
├── random_forest_model.pkl     ← Trained model (from notebook)
├── scaler.pkl                  ← Scaler (from notebook)
├── cic_to_ml.py                ← ML prediction service
├── topology.py                 ← Mininet topology
├── sdn_ddos_controller.py      ← Ryu SDN controller
└── ddos-detection-using-machine-learning.ipynb
```

---

## Phase 4: Run the Demo

You need **4 terminal windows**. Start them in this order:

### Terminal 1 — Ryu Controller

```bash
cd ~/CNS-Project
ryu-manager sdn_ddos_controller.py
```

Wait for:
```
DDoS Mitigation Controller Started
[+] Prediction monitor started (polling cic_with_predictions.csv every 5s)
```

### Terminal 2 — Mininet Topology

```bash
cd ~/CNS-Project
sudo python3 topology.py
```

Wait for `mininet>` prompt. In Terminal 1 you should see: `[+] Switch connected`

### Terminal 3 — CICFlowMeter

```bash
cd ~/CNS-Project
sudo cicflowmeter -i s1-eth1 -c cicflows.csv
sudo ./run_cicflowmeter.sh -i s1-eth1 -c cicflows.csv
```

### Terminal 4 — ML Prediction Service

```bash
cd ~/CNS-Project
python3 cic_to_ml.py
```

Wait for:
```
[+] Model loaded: random_forest_model.pkl
[+] Scaler loaded: scaler.pkl
[+] Polling cicflows.csv every 2s...
```

---

## Phase 5: Test Normal Traffic

In **Terminal 2** (Mininet CLI):

```
mininet> h1 ping h2 -c 5
```

Check **Terminal 4** — should show:
```
[Cycle 1] Flows: 5 | Benign: 5 | Attacks: 0
```

✅ Normal traffic passes through.

---

## Phase 6: Simulate a DDoS Attack

### SYN Flood

In **Terminal 2** (Mininet CLI):

```
mininet> h1 hping3 -S --flood -V -p 80 10.0.0.2
```

### What to observe:

**Terminal 4** (ML service):
```
[Cycle 3] Flows: 150 | Benign: 2 | Attacks: 148
  Attack types: {'Syn': 148}
```

**Terminal 1** (Ryu controller):
```
[BLOCKED] 10.0.0.1 → 10.0.0.2 (Attack: Syn)
[+] DROP rule installed: 10.0.0.1 → 10.0.0.2 (timeout=300s)
```

### UDP Flood (alternative attack)

```
mininet> h1 hping3 --udp --flood -p 53 10.0.0.2
```

---

## Phase 7: Verify Mitigation

### Check flow rules on the switch

```bash
sudo ovs-ofctl -O OpenFlow13 dump-flows s1
```

Expected output includes:
```
priority=100, ip, nw_src=10.0.0.1, nw_dst=10.0.0.2 actions=drop
```

### Verify traffic is blocked

In Mininet CLI (stop hping3 with Ctrl+C first):
```
mininet> h1 ping h2 -c 3
```

Pings should **FAIL** — the DROP rule is blocking h1 → h2 traffic.

After **300 seconds** (idle timeout), the rule expires and traffic resumes.

---

## Shutdown

```
mininet> exit          # Stop Mininet (Terminal 2)
Ctrl+C                 # Stop other terminals
sudo mn -c             # Clean up Mininet
```

---

## Troubleshooting

| Problem | Solution |
|---------|----------|
| `ryu-manager: command not found` | `python3 -m ryu.cmd.manager sdn_ddos_controller.py` |
| `ALREADY_HANDLED` import error | Run the `sed` patch from Phase 1.4 |
| `collections.MutableMapping` error | `pip3 install dnspython==2.6.1` |
| `eventlet` immutable type error | `pip3 install eventlet==0.35.2` |
| Port 6653 in use | `sudo fuser -k 6653/tcp` |
| Mininet cleanup needed | `sudo mn -c` |
| `cicflows.csv` not created | Check CICFlowMeter is running on `s1-eth1` |
| Model file not found | Ensure `.pkl` files are in `~/CNS-Project/` |

---

## Commands Cheat Sheet

| What | Command | Terminal |
|------|---------|----------|
| Start Ryu | `ryu-manager sdn_ddos_controller.py` | T1 |
| Start Mininet | `sudo python3 topology.py` | T2 |
| Start CICFlowMeter | `sudo cicflowmeter -i s1-eth1 -c cicflows.csv` | T3 |
| Start ML service | `python3 cic_to_ml.py` | T4 |
| Normal traffic | `h1 ping h2` | T2 |
| SYN Flood | `h1 hping3 -S --flood -p 80 10.0.0.2` | T2 |
| UDP Flood | `h1 hping3 --udp --flood -p 53 10.0.0.2` | T2 |
| Check flow rules | `sudo ovs-ofctl -O OpenFlow13 dump-flows s1` | Any |
| Clean Mininet | `sudo mn -c` | Any |
