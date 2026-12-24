# Methodology

1. Confirm host live without ICMP: ARP scan same-subnet (`arp-scan --localnet`) or `nmap -Pn`.
2. Enumerate ports without ping: `nmap -Pn -n -p- --min-rate 5000 <ip>`.
3. Flag TCP/7680 open as DOSvc: `nmap -Pn -p7680 -sV --version-light`.
4. Probe protocol: send empty-read first, then Swarm protocol handshake frame
   `htonl(len) || "Swarm protocol" || infohash[32] || peer_id[20]`.
5. Record observation only; re-scan later because idle DoSvc stops listening.

References:
- Microsoft Learn — Delivery Optimization ports
- Sygnia — Windows Update Delivery Optimization reverse engineering
- remyhax — DOing More Harm
