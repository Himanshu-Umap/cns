#!/bin/bash
# ============================================================
# Launch Script for SDN DDoS Detection Demo
#
# Starts all 4 components in the correct order:
#   1. Ryu SDN Controller
#   2. Mininet Topology
#   3. CICFlowMeter (traffic capture)
#   4. ML Prediction Service
#
# Usage: sudo bash launch_demo.sh
# ============================================================

set -e

PROJECT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$PROJECT_DIR"

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m' # No Color

# PID tracking for cleanup
RYU_PID=""
CIC_PID=""
ML_PID=""

cleanup() {
    echo -e "\n${YELLOW}[*] Shutting down all components...${NC}"

    if [ -n "$ML_PID" ]; then
        kill $ML_PID 2>/dev/null && echo "  [+] ML service stopped"
    fi
    if [ -n "$CIC_PID" ]; then
        kill $CIC_PID 2>/dev/null && echo "  [+] CICFlowMeter stopped"
    fi
    if [ -n "$RYU_PID" ]; then
        kill $RYU_PID 2>/dev/null && echo "  [+] Ryu controller stopped"
    fi

    # Clean Mininet
    sudo mn -c 2>/dev/null
    echo -e "${GREEN}[+] Cleanup complete.${NC}"
    exit 0
}

trap cleanup EXIT INT TERM

echo -e "${CYAN}============================================================${NC}"
echo -e "${CYAN}  SDN DDoS Detection & Mitigation - Demo Launcher${NC}"
echo -e "${CYAN}============================================================${NC}"

# ---- Pre-checks ----
echo -e "\n${YELLOW}[*] Pre-flight checks...${NC}"

if [ ! -f "random_forest_model.pkl" ]; then
    echo -e "${RED}[!] random_forest_model.pkl not found!${NC}"
    echo "    Export it from the Jupyter notebook first."
    exit 1
fi

if [ ! -f "scaler.pkl" ]; then
    echo -e "${RED}[!] scaler.pkl not found!${NC}"
    echo "    Export it from the Jupyter notebook first."
    exit 1
fi

if [ ! -f "sdn_ddos_controller.py" ]; then
    echo -e "${RED}[!] sdn_ddos_controller.py not found!${NC}"
    exit 1
fi

if [ ! -f "topology.py" ]; then
    echo -e "${RED}[!] topology.py not found!${NC}"
    exit 1
fi

echo -e "${GREEN}  [+] All required files found${NC}"

# ---- Clean previous state ----
echo -e "\n${YELLOW}[*] Cleaning previous state...${NC}"
sudo mn -c 2>/dev/null || true
rm -f cicflows.csv cic_with_predictions.csv
echo -e "${GREEN}  [+] Clean state${NC}"

# ---- Step 1: Start Ryu Controller ----
echo -e "\n${CYAN}[1/4] Starting Ryu SDN Controller...${NC}"
ryu-manager sdn_ddos_controller.py &
RYU_PID=$!
sleep 3

if kill -0 $RYU_PID 2>/dev/null; then
    echo -e "${GREEN}  [+] Ryu controller running (PID: $RYU_PID)${NC}"
else
    echo -e "${RED}  [!] Ryu controller failed to start${NC}"
    exit 1
fi

# ---- Step 2: Start Mininet ----
echo -e "\n${CYAN}[2/4] Starting Mininet topology...${NC}"
echo -e "${YELLOW}  [*] Mininet will open in this terminal.${NC}"
echo -e "${YELLOW}  [*] Open NEW terminals for steps 3 and 4:${NC}"
echo ""
echo -e "  ${GREEN}Terminal 2 (CICFlowMeter):${NC}"
echo -e "    sudo cicflowmeter -i s1-eth1 -c $PROJECT_DIR/cicflows.csv"
echo ""
echo -e "  ${GREEN}Terminal 3 (ML Service):${NC}"
echo -e "    cd $PROJECT_DIR && python3 cic_to_ml.py"
echo ""
echo -e "  ${GREEN}Then in Mininet CLI, try:${NC}"
echo -e "    h1 ping h2                        ${YELLOW}(normal traffic)${NC}"
echo -e "    h1 hping3 -S --flood -p 80 h2     ${RED}(SYN flood)${NC}"
echo -e "    h1 hping3 --udp --flood -p 53 h2  ${RED}(UDP flood)${NC}"
echo ""
echo -e "${CYAN}------------------------------------------------------------${NC}"

# Start Mininet (this blocks - user interacts with CLI)
sudo python3 topology.py
