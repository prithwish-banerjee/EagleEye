import tempfile
from pathlib import Path
import pandas as pd
import streamlit as st

from modules.packet_analyzer import (
    PacketAnalysisError, analyse_pcap, load_sample_traffic,
)
from modules.report_generator import build_observation_rows
from modules.traffic_visualizer import protocol_chart


def render():
    st.title("Network Traffic Analysis")
    st.caption("Use only authorised captures or the included synthetic sample.")
    source = st.radio("Dataset source", ["Included sample traffic", "Upload PCAP/PCAPNG"],
                      horizontal=True)

    if source.startswith("Included"):
        frame = load_sample_traffic()
    else:
        uploaded = st.file_uploader("Upload an authorised capture",
                                    type=["pcap", "pcapng"])
        if uploaded:
            suffix = Path(uploaded.name).suffix
            temp_path = None
            try:
                with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as temp:
                    temp.write(uploaded.getbuffer())
                    temp_path = temp.name
                frame = analyse_pcap(temp_path)
            except PacketAnalysisError as error:
                st.session_state["traffic_frame"] = None
                st.error(str(error))
                return
            finally:
                if temp_path and Path(temp_path).exists():
                    Path(temp_path).unlink()
        else:
            st.session_state["traffic_frame"] = None
            st.info("Upload an authorised PCAP/PCAPNG file to begin real capture analysis.")
            return

    st.session_state["traffic_frame"] = frame
    status = frame.attrs.get("capture_status")
    if not status and "capture_status" in frame.columns and not frame.empty:
        status = frame["capture_status"].iloc[0]
    status = status or "Traffic dataframe supplied; provenance not specified"
    st.info(status)

    c1, c2, c3 = st.columns(3)
    c1.metric("Packets", len(frame))
    protocol_count = frame["protocol"].nunique() if "protocol" in frame.columns else 0
    c2.metric("Unique protocols", protocol_count)
    sanitised_count = 0
    if "source_ip" in frame.columns:
        sanitised_count += int(frame["source_ip"].astype(str).str.contains("xxx|sanitized").sum())
    if "destination_ip" in frame.columns:
        sanitised_count += int(frame["destination_ip"].astype(str).str.contains("xxx|sanitized").sum())
    c3.metric("Sanitised endpoint fields", sanitised_count)

    chart = protocol_chart(frame)
    st.plotly_chart(chart, use_container_width=True)

    display_columns = [
        "packet_number", "timestamp", "source_ip", "destination_ip",
        "source_port", "destination_port", "protocol", "dns_query",
        "http_method", "http_status", "tls_handshake",
    ]
    available = [column for column in display_columns if column in frame.columns]
    st.subheader("Packet observations")
    st.dataframe(frame[available], use_container_width=True)

    st.subheader("Packet observation table")
    provenance = frame.attrs.get("capture_type", "unknown")
    observations = pd.DataFrame(
        build_observation_rows(frame, provenance),
        columns=["Protocol/Field", "Observation", "Meaning", "Limitation"],
    )
    st.table(observations)

    st.subheader("Wireshark display filter guide")
    filters = pd.DataFrame([
        ["dns", "Displays DNS packets.", "dns"],
        ["tcp", "Displays TCP packets.", "tcp"],
        ["http", "Displays HTTP packets.", "http"],
        ["tls", "Displays TLS packets.", "tls"],
        ["tcp.port == 443", "Displays traffic using TCP port 443.", "tcp.port == 443"],
        ["tcp.port == 80", "Displays traffic using TCP port 80.", "tcp.port == 80"],
        ["dns.qry.name", "Displays DNS query-name fields.", "dns.qry.name"],
        ["tls.handshake.type == 1", "Displays TLS ClientHello handshakes.", "tls.handshake.type == 1"],
        ["ip.addr == 192.168.1.1", "Displays packets involving one IPv4 address.", "ip.addr == 192.168.1.1"],
    ], columns=["Display filter", "Use", "Example"])
    st.table(filters)
    st.caption("These are Wireshark display filters, not capture filters.")
    st.markdown(
        "**Safe workflow:** select only relevant packets, expand protocol layers in the "
        "packet-details pane, redact private IPs and identifiers, then export or generate "
        "a sanitised report. Capture only traffic you own or are authorised to inspect."
    )
    st.subheader("Wireshark screenshot evidence")
    st.markdown(
        "Capture genuine screenshots from an authorised local test; the toolkit does not create "
        "screenshots. For HTTP, run `python -m http.server 8000` and browse to "
        "`http://localhost:8000`. For HTTPS, use a local HTTPS test endpoint or an approved test "
        "site on an authorised interface. Do not intercept or decrypt third-party traffic."
    )
    st.table(pd.DataFrame([
        ["DNS query", "`dns`", "Record queried name, response visibility and packet numbers."],
        ["TCP handshake", "`tcp` or `tcp.flags.syn == 1", "Record visible SYN, SYN-ACK and ACK packets and any capture gaps."],
        ["HTTP request", "`http`", "Record visible method, host/path and response status if available."],
        ["TLS handshake", "`tls`", "Record ClientHello/ServerHello fields; application content stays encrypted."],
        ["HTTP/HTTPS comparison", "`tcp.port == 80` / `tcp.port == 443` plus protocol filters", "Compare only observed metadata and note that port alone does not establish protocol."],
    ], columns=["Evidence item", "Wireshark filter", "Observation to record"]))


if __name__ == "__main__":
    render()
