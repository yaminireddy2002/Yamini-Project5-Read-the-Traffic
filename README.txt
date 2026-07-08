Project 5 – Read the Traffic
Student Name: Yamini

This project analyzes network flow data for Grace Covenant Church and K-8 School. The detector builds a per-host behavioral baseline from baseline_flows.csv and compares one suspicious live traffic window against that baseline.

Files Included:
- flow_detector.py
- baseline_flows.csv
- window_flows.csv
- gpu_fabric_check.sh
- REPORT.docx
- MEMO.docx
- AI_USAGE.txt
- README.txt

Requirements:
Python 3.10 or newer

Run Command:
python flow_detector.py baseline_flows.csv window_flows.csv --show-baseline

Program Features:
- Builds a per-host baseline
- Calculates p95 bytes_out for each host
- Records normal destinations
- Records normal destination ports
- Detects beaconing
- Detects port scanning
- Detects data exfiltration
- Prints explainable evidence for each finding

Expected Findings:
- Beaconing from 10.20.4.62 to 203.0.113.77:8443
- Port scan from 10.20.4.77 to multiple internal hosts
- Exfiltration from 10.20.4.45 to 198.51.100.42:443

Submission:
This repository includes the detector code, starter data files, REPORT.docx, MEMO.docx, AI_USAGE.txt, and README.txt.

Author:
Yamini
