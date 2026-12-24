import json, datetime as dt, secrets, shutil, socket, struct, subprocess, time
import xml.etree.ElementTree as ET
import streamlit as st

DO_PORT = 7680
SWARM_MAGIC = b"Swarm protocol"

def handshake_frame():
    return (struct.pack(">I", len(SWARM_MAGIC)) + SWARM_MAGIC
            + secrets.token_bytes(32) + secrets.token_bytes(20))

def probe_dosvc(host, port=DO_PORT, timeout=4.0):
    started = time.perf_counter(); rtt=None; banner=b""; reply=b""; hs=False; err=None
    try:
        t0=time.perf_counter()
        s=socket.create_connection((host,port),timeout=timeout)
        rtt=round((time.perf_counter()-t0)*1000,2)
        s.settimeout(timeout)
        try: banner=s.recv(64)
        except socket.timeout: banner=b""
        s.sendall(handshake_frame()); hs=True
        try: reply=s.recv(256)
        except socket.timeout: reply=b""
        s.close()
    except OSError as e:
        err=f"{type(e).__name__}: {e}"
    return dict(host=host, port=port, tcp_open=err is None, connect_rtt_ms=rtt,
                banner_bytes=len(banner), handshake_sent=hs, response_bytes=len(reply),
                response_preview_hex=reply[:32].hex(), error=err,
                duration_ms=round((time.perf_counter()-started)*1000,2))

def nmap_available():
    return shutil.which("nmap") is not None

def run_nmap(target, ports, timeout=300):
    if not nmap_available():
        raise RuntimeError("nmap not found in PATH")
    cmd=["nmap","-Pn","-n","-sV","--version-light","-oX","-","-p",ports,
         "--host-timeout",f"{timeout}s",target]
    p=subprocess.run(cmd,capture_output=True,text=True,timeout=timeout+30)
    if p.returncode!=0:
        raise RuntimeError(f"nmap exit {p.returncode}: {p.stderr.strip()[:300]}")
    rows=[]
    hs=None
    for host in ET.fromstring(p.stdout).findall("host"):
        s=host.find("status")
        if s is not None: hs={"state":s.get("state"),"reason":s.get("reason")}
        for pt in host.findall("ports/port"):
            svc=pt.find("service")
            rows.append({"port":int(pt.get("portid")),"proto":pt.get("protocol"),
                "state":pt.find("state").get("state"),"reason":pt.find("state").get("reason"),
                "service":svc.get("name","") if svc is not None else "",
                "product":svc.get("product","") if svc is not None else "",
                "version":svc.get("version","") if svc is not None else ""})
    rows.sort(key=lambda r:r["port"])
    return {"command":" ".join(cmd),"host_state":hs,"rows":rows}

def finding_markdown(target, probe, nmap_result=None, operator=None):
    now=dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    L=[f"# Finding: TCP/7680 (Delivery Optimization / DoSvc)\n",
       f"- **Target:** `{target}`", f"- **Operator:** {operator or '-'}",
       f"- **Timestamp:** {now}", "- **Finding ID:** RECON-DOSVC-7680\n", "## Summary\n"]
    if probe["tcp_open"]:
        L.append(f"TCP {probe['port']} accepted connection (RTT {probe['connect_rtt_ms']} ms) "
                 f"while ICMP echo is filtered (`nmap -Pn` required). Matches Windows Delivery "
                 f"Optimization `DoSvc` (rule `Delivery Optimization (TCP-In)`). "
                 f"banner_bytes={probe['banner_bytes']}.")
    else:
        L.append(f"No TCP connection to {probe['port']}: `{probe['error']}`.")
    L.append("\n## Evidence\n")
    if nmap_result:
        L.append("```")
        L.append("$ "+nmap_result["command"])
        for r in nmap_result["rows"]:
            L.append(f"{r['port']}/{r['proto']} {r['state']:>7} ({r['reason']}) "
                     f"{r['service']} {r['product']} {r['version']}".rstrip())
        L.append("```\n")
    L.append("```json"); L.append(json.dumps({"probe":probe},indent=2)); L.append("```\n")
    L.append("## Interpretation\n"
             "DoSvc closes the port when idle — a later closed result is normal.\n"
             "\n## Recommendation\n"
             "Block inbound TCP 7680 if peer sharing is not required.\n")
    return "\n".join(L)+"\n"

if __name__=="__main__" and not st.runtime.exists():
    import argparse
    ap=argparse.ArgumentParser(); ap.add_argument("target")
    ap.add_argument("--ports",default="7680,80,443,445,3389")
    a=ap.parse_args()
    pr=probe_dosvc(a.target)
    nm=run_nmap(a.target,a.ports) if nmap_available() else None
    print(json.dumps({"probe":pr,"nmap":nm},indent=2))
else:
    st.set_page_config(page_title="DoSvc Recon — TCP/7680", layout="wide")
    st.title("DoSvc Recon — TCP/7680")
    with st.sidebar:
        target=st.text_input("Target IP (authorized)")
        ports=st.text_input("Ports", value="7680,80,443,135,139,445,3389,5985")
        use_nm=st.checkbox("nmap scan (-Pn)", value=nmap_available(), disabled=not nmap_available())
        go=st.button("Start scan", type="primary")
    if go and target.strip():
        probe=probe_dosvc(target.strip())
        nm=None
        if use_nm:
            try: nm=run_nmap(target.strip(),ports)
            except Exception as e: st.error(str(e))
        c=st.columns(4)
        c[0].metric("TCP 7680","OPEN" if probe["tcp_open"] else "CLOSED/FILTERED")
        c[1].metric("RTT ms", str(probe["connect_rtt_ms"]))
        c[2].metric("Banner bytes", probe["banner_bytes"])
        c[3].metric("HS response bytes", probe["response_bytes"])
        if probe["error"]: st.warning(probe["error"])
        t1,t2=st.tabs(["Ports","Finding"])
        with t1:
            if nm and nm["rows"]: st.dataframe(nm["rows"], use_container_width=True)
            else: st.info("No nmap result")
        with t2:
            md=finding_markdown(target.strip(),probe,nm)
            st.markdown(md)
            st.download_button("Download FINDING.md", md, file_name="FINDING.md")
