import streamlit as st

from config import ASSETS_DIR, DOCS_DIR
from modules.report_generator import generate_poster, generate_project_report
from modules.phishing_detector import load_mock_messages


def render():
    st.title("Project Report and Evidence")
    st.caption(
        "Generated locally with ReportLab. The report uses the selected traffic dataframe "
        "and labels synthetic, actual uploaded, or unspecified provenance."
    )

    col1, col2 = st.columns(2)
    with col1:
        st.subheader("Awareness poster")
        if st.button("Generate awareness poster"):
            poster = generate_poster(ASSETS_DIR / "awareness_poster.pdf")
            st.session_state["poster_path"] = poster
        poster_path = st.session_state.get("poster_path")
        if poster_path:
            with open(poster_path, "rb") as handle:
                st.download_button("Download awareness poster", handle,
                                   file_name="awareness_poster.pdf",
                                   mime="application/pdf")

    with col2:
        st.subheader("Project report")
        if st.button("Generate project report"):
            report = generate_project_report(
                DOCS_DIR / "project_report.pdf",
                traffic=st.session_state.get("traffic_frame"),
                phishing_examples=load_mock_messages(),
            )
            st.session_state["report_path"] = report
        report_path = st.session_state.get("report_path")
        if report_path:
            with open(report_path, "rb") as handle:
                st.download_button("Download project report", handle,
                                   file_name="project_report.pdf",
                                   mime="application/pdf")

    st.subheader("Evidence classification")
    st.markdown(
        "- **Included sample traffic:** synthetic demonstration CSV data.\n"
        "- **Uploaded capture:** actual fields from an authorised local PCAP/PCAPNG capture only when TShark successfully parses it; failures are reported without sample-data substitution.\n"
        "- **Hypothetical examples:** fictional phishing messages used only for offline training."
    )
    st.subheader("Wireshark screenshot evidence")
    st.markdown(
        "Take genuine screenshots from an authorised local test; the toolkit does not generate "
        "or simulate evidence images. Run `python -m http.server 8000` and visit "
        "`http://localhost:8000` for a local HTTP request. For HTTPS, use a local HTTPS test "
        "endpoint or an approved test site on an interface you are authorised to capture. "
        "Stop promptly, redact identifying details, and never intercept or decrypt third-party traffic."
    )
    st.table([
        ["Evidence item", "Filter", "Record"],
        ["DNS query", "`dns`", "Queried name, response visibility and packet numbers."],
        ["TCP handshake", "`tcp`", "Observed SYN, SYN-ACK and ACK packets; note missing packets."],
        ["HTTP request", "`http`", "Visible method, host/path and response status if present."],
        ["TLS handshake", "`tls`", "Observed handshake metadata; application payload remains encrypted."],
        ["HTTP/HTTPS comparison", "`tcp.port == 80` / `tcp.port == 443`", "Observed metadata and capture limitations; port alone does not establish protocol."],
    ])
    st.caption(
        "Observation log: capture date/time, interface, filter, authorised action, packet numbers, "
        "observed fields, screenshot filename and redactions. Record only what the capture shows."
    )
    st.subheader("Ethical and legal boundaries")
    st.warning(
        "Never capture third-party traffic, collect credentials, perform decryption or "
        "man-in-the-middle attacks, scan unauthorised networks or send the fictional "
        "messages to real users. Sanitise private identifiers before reporting."
    )


if __name__ == "__main__":
    render()
