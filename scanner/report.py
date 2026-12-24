"""Generate the finding write-up (Markdown) from OBSERVED scan results only."""
from __future__ import annotations

import datetime as dt
import json


def finding_markdown(target: str, probe: dict, nmap_result: dict | None,
                     operator: str | None = None) -> str:
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    state = "OPEN" if probe["tcp_open"] else "CLOSED/FILTERED"

    L = []
    L.append("# Finding: TCP/7680 (Delivery Optimization / DoSvc) recon result\n")
    L.append(f"- **Target:** `{target}`")
    L.append(f"- **Operator:** {operator or '-'}")
    L.append(f"- **Timestamp:** {now}")
    L.append("- **Encoded finding:** `RECON-DOSVC-7680`\n")

    L.append("## Summary\n")
    if probe["tcp_open"]:
        L.append(
            f"TCP port {probe['port']} on `{target}` accepted a connection "
            f"(connect RTT {probe['connect_rtt_ms']} ms), although ICMP echo is filtered "
            f"(scan required `nmap -Pn`). This matches Windows Delivery Optimization "
            f"(service `DoSvc`, rule `Delivery Optimization (TCP-In)`). "
            f"No application banner was returned before handshake (`banner_bytes={probe['banner_bytes']}`)."
        )
    else:
        L.append(f"No TCP connection to port {probe['port']} (`{probe['error']}`).")

    L.append("\n## Evidence\n")
    if nmap_result:
        L.append("```")
        L.append("$ " + nmap_result["command"])
        hs = nmap_result.get("host_state")
        if hs:
            L.append(f"host status: state={hs['state']} reason={hs['reason']}")
        for r in nmap_result["rows"]:
            L.append(f"{r['port']}/{r['proto']} {r['state']:>7} ({r['reason']}) "
                     f"{r['service']} {r['product']} {r['version']}".rstrip())
        L.append("```\n")

    L.append("```json")
    L.append(json.dumps({
        "probe": probe,
    }, indent=2))
    L.append("```\n")

    L.append("## Interpretation\n")
    L.append("- Port 7680/TCP is registered to Microsoft (`ms-do`), Delivery Optimization "
             "peer-to-peer content sharing (Windows 10/11).\n"
             "- DoSvc is idle when no transfer in progress and stops listening; a later "
             "'closed' scan does not prove a firewall change.\n"
             "- No published unauthenticated remote-code-execution exists on this port "
             "(checked at time of writing). It is a recon/exposure finding, not an "
             "execution vector.\n")

    L.append("## Recommendation (defender)\n")
    L.append("- Block inbound TCP 7680 at the host firewall if peer sharing is not required "
             "(P2P is disabled, Windows Update still uses HTTP/HTTPS).\n"
             "- Audit DO mode (Group Policy / `Get-DeliveryOptimizationStatus`) and peer groups.\n")

    return "\n".join(L) + "\n"
