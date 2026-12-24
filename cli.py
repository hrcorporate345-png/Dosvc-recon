#!/usr/bin/env python3
"""dosvc-recon CLI. Usage: python cli.py scan <IP> [--ports 7680,80,443,...]"""
import argparse
import json
from scanner.probe import probe_dosvc
from scanner.nm import run_nmap, nmap_available
from scanner.report import finding_markdown


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_scan = sub.add_parser("scan")
    p_scan.add_argument("target")
    p_scan.add_argument("--ports", default="7680,80,443,135,139,445,3389,5985")
    p_scan.add_argument("--no-nmap", action="store_true")
    p_scan.add_argument("--md", help="write finding markdown to file")
    p_scan.add_argument("--json", dest="jsonout", help="write raw JSON to file")

    args = ap.parse_args()

    probe = probe_dosvc(args.target).to_dict()
    nmap_result = None
    if not args.no_nmap and nmap_available():
        nmap_result = run_nmap(args.target, args.ports)

    print(json.dumps({"probe": probe, "nmap": nmap_result}, indent=2))

    if args.md or args.jsonout:
        if args.md:
            with open(args.md, "w") as f:
                f.write(finding_markdown(args.target, probe, nmap_result))
        if args.jsonout:
            with open(args.jsonout, "w") as f:
                json.dump({"probe": probe, "nmap": nmap_result}, f, indent=2)


if __name__ == "__main__":
    main()
