# Finding: TCP/7680 (Delivery Optimization / DoSvc) reachable while ICMP filtered

| Field | Value |
|---|---|
| Encoded finding | RECON-DOSVC-7680 |
| Target | `<fill from scan output>` |
| Port | TCP/7680 (`ms-do`, Microsoft Delivery Optimization peer-to-peer) |
| Detection | TCP connect accepted with `nmap -Pn` service scan |
| Status | Recon / exposure finding (no published RCE at time of writing) |

## Observation

ICMP echo did not respond (target required `nmap -Pn`), but TCP port 7680
accepted a connection. That matches Windows Delivery Optimization (`DoSvc`),
which ships an inbound allow rule `Delivery Optimization (TCP-In)` limited to
the service.

## Evidence

Run `python cli.py scan <TARGET_IP> --md report.md` and paste the generated
command/output block here (tool writes observed values automatically).

## Why it matters

- DoSvc peer protocol is plain TCP (no TLS), unauthenticated handshake
  (`Swarm protocol` frame: header + 32-byte infohash + 20-byte peer id).
- Exposes that P2P sharing is reachable from this network segment.
- No banner; empty probe response is expected behavior.

## Defender remediation

- Block inbound TCP 7680 unless peer sharing is required.
- Review DO mode (`DODownloadMode`) and peer groups.
