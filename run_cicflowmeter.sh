#!/bin/bash
# Wrapper script to run cicflowmeter with sudo
# This sets the PYTHONPATH to include user-installed packages

PYTHONPATH=/home/ansh/.local/lib/python3.10/site-packages python3 -c "from cicflowmeter.sniffer import main; main()" "$@"
