import streamlit as st
import pandas as pd

from modules.packet_analyzer import load_sample_traffic
from modules.traffic_visualizer import protocol_chart, timeline_chart
from modules.phishing_detector import load_mock_messages


def dashboard_metrics(frame):
    if frame is None or not isinstance(frame, pd.DataFrame):
        frame = load_sample_traffic()
    if "protocol" not in frame.columns:
        protocol = pd.Series("", index=frame.index, dtype=str)
    else:
        protocol = frame["protocol"].fillna("Other").astype(str).str.upper()

    has_http = protocol.str.contains("HTTP", regex=False)
    has_tls = protocol.str.contains("TLS|HTTPS", regex=True)
    return {
        "total": len(frame),
        "dns": int(protocol.str.contains("DNS", regex=False).sum()),
        "tcp": int(protocol.str.contains("TCP", regex=False).sum()),
        "http": int((has_http & ~has_tls).sum()),
        "tls": int(has_tls.sum()),
    }


def _traffic_label(frame):
    if frame is None:
        return "Selected dataset: synthetic demonstration data"
    status = frame.attrs.get("capture_status")
    if not status and "capture_status" in frame.columns and not frame.empty:
        status = frame["capture_status"].iloc[0]
    return f"Selected dataset: {status or 'traffic data; provenance not specified'}"


def render():
    st.title("Security Operations Overview")
    frame = st.session_state.get("traffic_frame")
    if frame is None or not isinstance(frame, pd.DataFrame):
        frame = load_sample_traffic()
    st.caption(_traffic_label(frame))
    metrics = dashboard_metrics(frame)
    messages = load_mock_messages()

    c1, c2, c3, c4, c5, c6 = st.columns(6)
    c1.metric("Total packets", metrics["total"])
    c2.metric("DNS packets", metrics["dns"])
    c3.metric("TCP packets", metrics["tcp"])
    c4.metric("HTTP packets", metrics["http"])
    c5.metric("TLS packets", metrics["tls"])
    c6.metric("Mock phishing examples", len(messages))

    left, right = st.columns(2)
    with left:
        st.subheader("Protocol distribution")
        st.plotly_chart(protocol_chart(frame), use_container_width=True)
    with right:
        st.subheader("Traffic timeline")
        chart = timeline_chart(frame)
        if chart:
            st.plotly_chart(chart, use_container_width=True)

    st.subheader("Security insights")
    i1, i2, i3 = st.columns(3)
    i1.info("HTTP metadata is readable; application content should be assumed exposed.")
    i2.success("TLS protects application content in correctly configured HTTPS sessions.")
    i3.warning("HTTPS still reveals timing, packet size and network endpoints.")

    st.subheader("Project objectives and methodology")
    st.markdown(
        "- Understand packet protocols and network metadata.\n"
        "- Compare HTTP with HTTPS and explain visible information.\n"
        "- Identify suspicious indicators in fictional phishing messages.\n"
        "- Demonstrate responsible reporting and defence practices.\n\n"
        "**Method:** synthetic CSV data is available without Wireshark; authorised "
        "PCAP/PCAPNG files may be analysed with local TShark. IP addresses are sanitised."
    )


if __name__ == "__main__":
    render()
