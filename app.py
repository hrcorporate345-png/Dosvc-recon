import json
import streamlit as st
from scanner.probe import probe_dosvc, DO_PORT
from scanner.nm import run_nmap, nmap_available
from scanner.report import finding_markdown

st.set_page_config(page_title="DoSvc Recon — TCP/7680", page_icon="🔍", layout="wide")
st.title("DOSvc Recon — TCP/7680 (Delivery Optimization)")
st.caption("ICMP-filtered target recon without relying on ping • lab authorization required")

with st.sidebar:
    st.header("Scan")
    target = st.text_input("Target IP (authorized scope)", value="")
    ports = st.text_input("Ports (nmap)", value="7680,80,443,135,139,445,3389,5985")
    use_nmap = st.checkbox(f"nmap service scan (-Pn){'' if nmap_available() else ' — nmap not found'}",
                           value=nmap_available(), disabled=not nmap_available())
    run = st.button("Start scan", type="primary")

if run and target.strip():
    target = target.strip()
    with st.spinner("Probing TCP/7680 …"):
        probe = probe_dosvc(target).to_dict()
    nmap_result = None
    if use_nmap:
        with st.spinner("Running nmap -Pn …"):
            try:
                nmap_result = run_nmap(target, ports)
            except Exception as e:
                st.error(f"nmap failed: {e}")

    m1, m2, m3, m4 = st.columns(4)
    m1.metric("TCP 7680", "OPEN" if probe["tcp_open"] else "CLOSED/FILTERED")
    m2.metric("Connect RTT", f"{probe['connect_rtt_ms']} ms" if probe["connect_rtt_ms"] else "-")
    m3.metric("Banner bytes", probe["banner_bytes"])
    m4.metric("Handshake response bytes", probe["response_bytes"])

    if probe["error"]:
        st.warning(f"Probe error: {probe['error']}")

    tab1, tab2, tab3, tab4 = st.tabs(["Ports", "Probe JSON", "Finding", "Reproduce"])

    with tab1:
        if nmap_result:
            st.code(nmap_result["command"], language="bash")
            if nmap_result["rows"]:
                st.dataframe(nmap_result["rows"], use_container_width=True)
            else:
                st.info("No ports reported by nmap.")
        else:
            st.info("nmap not run.")

    with tab2:
        st.json({"probe": probe, "nmap": nmap_result})

    with tab3:
        md = finding_markdown(target, probe, nmap_result)
        st.markdown(md)
        st.download_button("Download FINDING.md", md, file_name="FINDING.md", mime="text/markdown")
        st.download_button("Download raw JSON",
                           json.dumps({"probe": probe, "nmap": nmap_result}, indent=2),
                           file_name="scan.json", mime="application/json")

    with tab4:
        st.code(
            f"nmap -Pn -n -sV --version-light -p {ports} {target}\n"
            f"python cli.py scan {target} --ports {ports}\n"
            f"nc -nv {target} {DO_PORT}",
            language="bash",
        )
else:
    st.info("Target IP daalein aur scan chalayein. Agar nmap missing ho to sirf TCP/7680 slot probe chalega.")
