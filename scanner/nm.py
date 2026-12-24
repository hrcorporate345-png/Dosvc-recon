"""nmap wrapper: always runs with -Pn because ICMP is filtered in this lab."""
from __future__ import annotations

import shutil
import subprocess
import xml.etree.ElementTree as ET


def nmap_available() -> bool:
    return shutil.which("nmap") is not None


def run_nmap(target: str, ports: str, timeout: int = 300) -> dict:
    if not nmap_available():
        raise RuntimeError("nmap not found in PATH (install it or use --no-nmap)")

    cmd = [
        "nmap", "-Pn", "-n", "-sV", "--version-light",
        "-oX", "-", "-p", ports,
        "--host-timeout", f"{timeout}s", target,
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 30)
    if proc.returncode != 0:
        raise RuntimeError(f"nmap exit {proc.returncode}: {proc.stderr.strip()[:400]}")

    rows = []
    host_state = None
    for host in ET.fromstring(proc.stdout).findall("host"):
        st_el = host.find("status")
        if st_el is not None:
            host_state = {"state": st_el.get("state"), "reason": st_el.get("reason")}
        for p in host.findall("ports/port"):
            svc = p.find("service")
            rows.append({
                "port": int(p.get("portid")),
                "proto": p.get("protocol"),
                "state": p.find("state").get("state"),
                "reason": p.find("state").get("reason"),
                "service": svc.get("name", "") if svc is not None else "",
                "product": svc.get("product", "") if svc is not None else "",
                "version": svc.get("version", "") if svc is not None else "",
            })

    rows.sort(key=lambda r: r["port"])
    return {"command": " ".join(cmd), "host_state": host_state, "rows": rows}
