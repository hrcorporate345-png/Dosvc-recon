# dosvc-recon

Recon tool for ICMP-filtered Windows 10/11 targets. Detects the Windows
Delivery Optimization (DoSvc) peer port **TCP/7680** without ping, probes the
Swarm-protocol handshake, and emits a finding report.

Background: during lab recon ping was blocked, yet TCP 7680 accepted a
connection. This repo documents that observation and automates it.

## Install

```bash
git clone https://github.com/<you>/dosvc-recon.git
cd dosvc-recon
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
# nmap recommended
sudo apt install nmap
```

## Run

```bash
streamlit run app.py
python cli.py scan <TARGET_IP> --ports 7680,80,443,445,3389 --md report.md
```

## What it does

1. `nmap -Pn` service scan (bypasses blocked ICMP).
2. Raw TCP connect to 7680 and Swarm-protocol handshake frame (public
   reverse engineering; service sends no banner).
3. Generates a Markdown finding from observed values only.

## Notes

- TCP 7680 has no published unauthenticated RCE — this is recon/exposure,
  not an execution vector.
- DoSvc stops listening when idle: a closed result later is normal.
- Only scan targets you are authorized to test.
