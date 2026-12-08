from pathlib import Path
from xml.sax.saxutils import escape
import pandas as pd
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.graphics.shapes import Drawing
from reportlab.graphics.charts.barcharts import VerticalBarChart
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    PageBreak,
)

from config import ASSETS_DIR, DOCS_DIR
from modules.packet_analyzer import load_sample_traffic, sanitise_ip
from modules.phishing_detector import load_mock_messages


def generate_poster(output_path=None):
    output_path = Path(output_path or ASSETS_DIR / "awareness_poster.pdf")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    doc = SimpleDocTemplate(str(output_path), pagesize=A4,
                            rightMargin=40, leftMargin=40, topMargin=40, bottomMargin=40)
    styles = getSampleStyleSheet()
    title = ParagraphStyle("PosterTitle", parent=styles["Title"], fontSize=30,
                           alignment=TA_CENTER, textColor=colors.HexColor("#08111F"),
                           spaceAfter=20)
    body = styles["BodyText"]
    items = [
        "CHECK THE SENDER",
        "INSPECT SUSPICIOUS LINKS",
        "BE CAREFUL WITH URGENT REQUESTS",
        "NEVER SHARE PASSWORDS OR OTPs",
        "AVOID UNEXPECTED ATTACHMENTS",
        "VERIFY REQUESTS THROUGH OFFICIAL CHANNELS",
        "REPORT SUSPICIOUS MESSAGES TO IT",
        "ENABLE MFA",
    ]
    story = [
        Paragraph("STOP. THINK. VERIFY.", title),
        Spacer(1, 12),
    ]
    for item in items:
        box = Table([[Paragraph(item, ParagraphStyle(
            "Box", parent=body, fontSize=14, leading=18,
            textColor=colors.HexColor("#08111F"), alignment=TA_CENTER))]],
            colWidths=[5.6 * inch], rowHeights=[0.48 * inch])
        box.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#BFEFFF")),
            ("BOX", (0, 0), (-1, -1), 1.5, colors.HexColor("#0EA5E9")),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ]))
        story.extend([box, Spacer(1, 8)])
    story.append(Spacer(1, 12))
    story.append(Paragraph(
        "<b>Think before you click.</b><br/>One careful decision can prevent a security incident.",
        ParagraphStyle("PosterFooter", parent=body, fontSize=16, leading=22,
                       alignment=TA_CENTER, textColor=colors.HexColor("#08111F"))))
    doc.build(story)
    return str(output_path)


def _column(frame, name):
    if name not in frame.columns:
        return pd.Series("", index=frame.index, dtype=str)
    return frame[name].fillna("").astype(str).str.strip()


def _protocol_families(frame):
    protocol = _column(frame, "protocol").str.upper()
    tls = protocol.str.contains("TLS|HTTPS|SSL", regex=True) | _column(
        frame, "tls_handshake"
    ).ne("")
    http = (
        protocol.str.contains("HTTP", regex=False)
        & ~protocol.str.contains("HTTPS|TLS|SSL", regex=True)
    ) | _column(frame, "http_method").ne("") | _column(frame, "http_status").ne("")
    dns = protocol.str.contains("DNS", regex=False) | _column(frame, "dns_query").ne("")
    tcp = protocol.str.contains("TCP", regex=False)
    for field in ("source_port", "destination_port", "tcp_syn", "tcp_ack"):
        tcp |= _column(frame, field).ne("")
    return {"DNS": dns, "TCP": tcp, "HTTP": http, "TLS": tls}


def build_observation_rows(frame, provenance="supplied traffic data"):
    """Build five evidence rows directly from the supplied packet dataframe."""
    families = _protocol_families(frame)
    prefix = "Synthetic demonstration: " if provenance == "synthetic" else ""
    rows = []

    dns_names = list(dict.fromkeys(value for value in _column(frame, "dns_query") if value))
    dns_observation = (
        f"{int(families['DNS'].sum())} DNS-labelled packet row(s)"
        + (f"; query field value(s): {', '.join(dns_names[:3])}" if dns_names else
           "; no query name was present")
        if families["DNS"].any() else "No DNS-labelled packet or DNS query field was present."
    )
    rows.append([
        "DNS / dns.qry.name", prefix + dns_observation,
        "DNS query fields can show requested names and help describe name resolution.",
        "Capture filters, encrypted DNS, missing response packets, or absent fields may hide lookups.",
    ])

    tcp_count = int(families["TCP"].sum())
    syn_count = int(_column(frame, "tcp_syn").eq("1").sum())
    ack_count = int(_column(frame, "tcp_ack").eq("1").sum())
    tcp_observation = (
        f"{tcp_count} TCP/transport row(s); SYN flag on {syn_count} row(s), "
        f"ACK flag on {ack_count} row(s) where flags were extracted."
        if tcp_count else "No TCP-labelled packet or TCP port/flag field was present."
    )
    rows.append([
        "TCP / flags and ports", prefix + tcp_observation,
        "TCP ports and SYN/ACK flags can indicate connection setup and transport activity.",
        "A partial capture may omit handshake packets; packet counts do not prove a session completed.",
    ])

    methods = list(dict.fromkeys(value for value in _column(frame, "http_method") if value))
    statuses = list(dict.fromkeys(value for value in _column(frame, "http_status") if value))
    http_observation = (
        f"{int(families['HTTP'].sum())} HTTP-labelled row(s); "
        f"methods: {', '.join(methods[:5]) or 'not present'}; "
        f"status codes: {', '.join(statuses[:5]) or 'not present'}."
        if families["HTTP"].any() else "No HTTP-labelled packet, method, or response status was present."
    )
    rows.append([
        "HTTP / method and status", prefix + http_observation,
        "Visible HTTP methods and status codes describe observed request/response metadata.",
        "This does not establish that a full exchange completed or expose all application context.",
    ])

    handshakes = list(dict.fromkeys(
        value for value in _column(frame, "tls_handshake") if value
    ))
    tls_observation = (
        f"{int(families['TLS'].sum())} TLS/HTTPS-labelled row(s); "
        f"handshake type(s): {', '.join(handshakes[:5]) or 'not present'}."
        if families["TLS"].any() else "No TLS/HTTPS label or TLS handshake field was present."
    )
    rows.append([
        "TLS / handshake", prefix + tls_observation,
        "TLS handshake metadata indicates connection setup; encrypted application content is not inspected.",
        "A partial capture may miss handshake messages; a TLS label alone does not validate trust or safety.",
    ])

    endpoint_rows = []
    for _, packet in frame.head(3).iterrows():
        source = sanitise_ip(packet.get("source_ip", ""))
        destination = sanitise_ip(packet.get("destination_ip", ""))
        protocol = str(packet.get("protocol", "") or "Other")
        if source or destination:
            endpoint_rows.append(f"{source or 'unknown'} -> {destination or 'unknown'} ({protocol})")
    endpoint_observation = (
        f"{len(frame)} packet row(s) supplied; sanitised endpoint examples: "
        + "; ".join(endpoint_rows)
        if len(frame) else "The supplied dataframe contains no packet rows."
    )
    rows.append([
        "Packet endpoints / protocol", prefix + endpoint_observation,
        "Sanitised endpoint and protocol fields provide a limited view of traffic paths.",
        "IP addresses are masked; endpoint metadata alone cannot identify a user or explain intent.",
    ])
    return rows


def _report_source(frame, supplied):
    if not supplied:
        return "Synthetic demonstration CSV (loaded because no traffic dataframe was supplied).", "synthetic"
    kind = str(frame.attrs.get("capture_type", "")).lower()
    status = frame.attrs.get("capture_status", "")
    if not status and "capture_status" in frame.columns and not frame.empty:
        status = frame["capture_status"].iloc[0]
    if kind == "actual" or "actual uploaded capture" in str(status).lower():
        return str(status or "Actual uploaded capture parsed with TShark"), "actual"
    if kind == "synthetic" or "synthetic" in str(status).lower():
        return str(status or "Synthetic demonstration data; not a captured trace"), "synthetic"
    return str(status or "Supplied traffic dataframe; provenance not specified"), "unknown"


def _safe_paragraph(value, style):
    text = escape(str(value)).replace("\n", "<br/>")
    return Paragraph(text, style)


def _table(rows, widths, header=True):
    wrapped = []
    body_style = getSampleStyleSheet()["BodyText"]
    body_style.fontSize = 7.5
    body_style.leading = 9
    header_style = ParagraphStyle(
        "ReportTableHeader", parent=getSampleStyleSheet()["Heading4"],
        fontSize=8, leading=9, textColor=colors.white,
    )
    for row_index, row in enumerate(rows):
        wrapped.append([
            _safe_paragraph(value, header_style if header and row_index == 0 else body_style)
            for value in row
        ])
    table = Table(wrapped, colWidths=widths, repeatRows=1 if header else 0, hAlign="LEFT")
    style = [
        ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#CBD5E1")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 5),
        ("RIGHTPADDING", (0, 0), (-1, -1), 5),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]
    if header:
        style.extend([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0D1928")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ])
    table.setStyle(TableStyle(style))
    return table


def _protocol_chart(counts):
    drawing = Drawing(460, 190)
    chart = VerticalBarChart()
    chart.x, chart.y = 42, 38
    chart.width, chart.height = 390, 125
    chart.data = [tuple(counts.values())]
    chart.categoryAxis.categoryNames = list(counts.keys())
    chart.categoryAxis.labels.fontSize = 7
    chart.valueAxis.labels.fontSize = 7
    chart.valueAxis.valueMin = 0
    maximum = max(counts.values(), default=0)
    chart.valueAxis.valueMax = max(1, maximum)
    chart.valueAxis.valueStep = max(1, (maximum + 4) // 5)
    chart.bars[0].fillColor = colors.HexColor("#35C8FF")
    drawing.add(chart)
    return drawing


def _packet_detail_rows(frame, maximum=20):
    columns = [
        "packet_number", "timestamp", "source_ip", "destination_ip",
        "source_port", "destination_port", "protocol", "dns_query",
        "http_method", "http_status", "tls_handshake",
    ]
    available = [column for column in columns if column in frame.columns]
    rows = [available]
    for _, packet in frame[available].head(maximum).iterrows():
        values = []
        for column in available:
            value = packet[column]
            if column in ("source_ip", "destination_ip"):
                value = sanitise_ip(value)
            values.append(str(value) if value is not None else "")
        rows.append(values)
    return rows, available


def generate_project_report(output_path=None, traffic=None, phishing_examples=None):
    output_path = Path(output_path or DOCS_DIR / "project_report.pdf")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    if traffic is None:
        frame = load_sample_traffic()
        supplied = False
    elif isinstance(traffic, pd.DataFrame):
        frame = traffic.copy()
        supplied = True
    else:
        raise TypeError("traffic must be a pandas DataFrame or None")
    source_label, provenance = _report_source(frame, supplied)
    examples = load_mock_messages() if phishing_examples is None else phishing_examples

    doc = SimpleDocTemplate(
        str(output_path), pagesize=A4, rightMargin=38, leftMargin=38,
        topMargin=40, bottomMargin=40,
    )
    styles = getSampleStyleSheet()
    styles["Title"].textColor = colors.HexColor("#08111F")
    styles["Heading1"].textColor = colors.HexColor("#0D4B69")
    styles["Heading2"].textColor = colors.HexColor("#0D4B69")
    story = [
        Paragraph("Network Traffic, HTTPS and Phishing Awareness Toolkit", styles["Title"]),
        Paragraph("Defensive cybersecurity project report", styles["Heading2"]),
        Spacer(1, 14),
        _safe_paragraph(f"Traffic evidence source: {source_label}", styles["BodyText"]),
        Paragraph(
            "This offline educational report uses only the supplied dataframe and the "
            "toolkit's explicitly labelled synthetic demonstration data when no dataframe is provided.",
            styles["BodyText"],
        ),
        PageBreak(),
    ]

    sections = [
        ("Abstract", "The Network Traffic, HTTPS and Phishing Awareness Toolkit is an offline defensive learning application. It presents labelled packet data, analyses authorised captures locally with TShark, compares HTTP and HTTPS metadata, and teaches recognition of suspicious messages through three fictional scenarios."),
        ("Introduction", "Network protocols expose different amounts of metadata. Learners also need to identify social-engineering cues without assuming that automated checks prove malicious intent. The toolkit combines packet-level observation with practical employee awareness."),
        ("Problem Statement", "A safe training project must make protocol behaviour understandable while protecting identifiers, distinguishing captured evidence from demonstration data, and avoiding misleading claims about encrypted traffic or phishing detection."),
        ("Objectives", "1. Visualise packet and protocol fields from supplied captures.<br/>2. Explain HTTP and HTTPS visibility differences.<br/>3. Provide understandable, non-definitive phishing indicators.<br/>4. Encourage authorised capture, sanitised reporting and responsible employee actions."),
        ("Tools and Technologies", "Python, Streamlit, Pandas, Plotly, TShark/Wireshark and ReportLab. The phishing analyser operates locally using transparent heuristic rules; it does not contact external services."),
        ("Architecture", "Streamlit navigation calls page modules. Packet analysis reads an uploaded PCAP/PCAPNG with local TShark and sanitises IP addresses. Pandas dataframes feed the dashboard and report. Fictional message data feeds the offline phishing analyser and awareness training."),
        ("Methodology", "Select the included synthetic CSV or upload an authorised capture. Uploaded files are parsed by TShark without substituting sample rows on errors. Protocol counts and observations below are computed from the dataframe passed to this report. IPs in packet details are masked. Phishing findings are rule-based indicators, not verdicts."),
    ]
    for heading, text in sections:
        story.append(Paragraph(heading, styles["Heading1"]))
        story.append(Paragraph(text, styles["BodyText"]))
        story.append(Spacer(1, 7))

    story.append(Paragraph("Actual Experimental Results", styles["Heading1"]))
    story.append(_safe_paragraph(f"Dataset classification: {source_label}", styles["BodyText"]))
    story.append(Paragraph(
        "Actual packet results are reported only when an actual uploaded capture dataframe is supplied. "
        "Synthetic or provenance-unknown data is labelled and is not presented as a real network experiment.",
        styles["BodyText"],
    ))
    if "protocol" in frame.columns:
        protocol_values = _column(frame, "protocol").replace("", "Other")
    else:
        protocol_values = pd.Series(["Other"] * len(frame), index=frame.index)
    protocol_counts = protocol_values.value_counts().to_dict()
    story.append(Paragraph("Protocol distribution (packet rows)", styles["Heading2"]))
    if protocol_counts:
        story.append(_protocol_chart(protocol_counts))
        story.append(_table(
            [["Protocol", "Packet rows"]] +
            [[name, str(count)] for name, count in protocol_counts.items()],
            [4.1 * inch, 1.0 * inch],
        ))
    else:
        story.append(Paragraph("No packet rows were present in the supplied capture.", styles["BodyText"]))
    story.append(Spacer(1, 8))

    story.append(Paragraph("Network Observations", styles["Heading1"]))
    observations = build_observation_rows(frame, provenance)
    story.append(_table(
        [["Protocol / field", "Observation", "Meaning", "Limitation"]] + observations,
        [1.05 * inch, 2.15 * inch, 1.45 * inch, 1.55 * inch],
    ))
    story.append(Spacer(1, 9))

    families = _protocol_families(frame)
    http_count = int(families["HTTP"].sum())
    tls_count = int(families["TLS"].sum())
    story.append(Paragraph("HTTP versus HTTPS Comparison", styles["Heading1"]))
    story.append(_table([
        ["Feature", "HTTP", "HTTPS / TLS"],
        ["Observed packet rows", str(http_count), str(tls_count)],
        ["Application content", "May be readable in an unencrypted capture.", "Protected by TLS; this tool does not decrypt it."],
        ["Network metadata", "Endpoints, ports, timing and sizes may be visible.", "Endpoints, ports, timing and sizes may remain visible."],
        ["Interpretation limit", "A method/status field alone does not prove a complete transaction.", "A TLS label does not prove a site is trustworthy or the session is correctly configured."],
    ], [1.3 * inch, 2.5 * inch, 2.5 * inch]))
    story.append(Spacer(1, 8))

    story.append(Paragraph("Sanitised Packet Details", styles["Heading1"]))
    packet_rows, detail_columns = _packet_detail_rows(frame)
    if detail_columns and len(packet_rows) > 1:
        story.append(_table(packet_rows, [6.3 * inch / len(detail_columns)] * len(detail_columns)))
        if len(frame) > 20:
            story.append(Paragraph("Showing the first 20 packet rows only.", styles["Italic"]))
    else:
        story.append(Paragraph("No packet detail rows are available in the supplied dataframe.", styles["BodyText"]))
    story.append(Spacer(1, 8))

    story.append(Paragraph("Wireshark Display Filters", styles["Heading1"]))
    story.append(_table([
        ["Filter", "Use"],
        ["dns", "Review DNS queries and responses."],
        ["tcp", "Review TCP packets and connection flags."],
        ["http", "Review visible HTTP requests and responses."],
        ["tls", "Review TLS handshake metadata; payload remains encrypted."],
        ["tcp.port == 80 / tcp.port == 443", "Filter common HTTP/HTTPS transport ports; port alone does not prove application protocol."],
        ["tls.handshake.type == 1", "Find TLS ClientHello messages."],
        ["dns.qry.name", "Inspect packets containing a DNS query name."],
    ], [2.4 * inch, 3.9 * inch]))
    story.append(Spacer(1, 8))

    story.append(Paragraph("Wireshark Screenshot Evidence", styles["Heading1"]))
    story.append(Paragraph(
        "No screenshots are generated by this toolkit. Capture genuine screenshots yourself from an "
        "authorised local test and attach them to a project submission only after redacting identifiers.",
        styles["BodyText"],
    ))
    story.append(Paragraph(
        "For a controlled test, start a local HTTP server (for example, "
        "<font name='Courier'>python -m http.server 8000</font>) and browse to "
        "<font name='Courier'>http://localhost:8000</font>. Capture only the loopback interface "
        "or a network you control. For HTTPS, use a local HTTPS test endpoint or an approved test site "
        "on an authorised interface; do not intercept or decrypt third-party traffic. Stop captures "
        "promptly and keep only the relevant packets.",
        styles["BodyText"],
    ))
    story.append(_table([
        ["Evidence item", "What to capture", "Observation to record"],
        ["DNS query", "A local test hostname lookup; filter `dns`.", "Query name, response presence, and whether the capture contains both directions."],
        ["TCP handshake", "A new local test connection; filter `tcp.flags.syn == 1` or `tcp`.", "SYN/SYN-ACK/ACK visibility and any missing packets."],
        ["HTTP request", "Request to the authorised local HTTP server; filter `http`.", "Visible method, host/path and response status if present."],
        ["TLS handshake", "Authorised HTTPS setup; filter `tls`.", "ClientHello/ServerHello metadata; do not claim encrypted content is readable."],
        ["HTTP/HTTPS comparison", "Matching test actions captured separately.", "Metadata visible in each trace and capture limitations."],
    ], [1.25 * inch, 2.45 * inch, 2.6 * inch]))
    story.append(Paragraph(
        "Observation log: record capture date/time, interface, filter, authorised test action, packet numbers, "
        "observed fields, screenshot filename, and any redactions. Leave fields blank until measured.",
        styles["BodyText"],
    ))
    story.append(Spacer(1, 8))

    story.append(Paragraph("Three Annotated Fictional Phishing Scenarios", styles["Heading1"]))
    if not examples:
        story.append(Paragraph("No fictional scenarios were supplied to the report.", styles["BodyText"]))
    for item in examples:
        story.append(_safe_paragraph(item.get("title", "Fictional scenario"), styles["Heading2"]))
        story.append(_safe_paragraph(f"Sender: {item.get('sender', '')}", styles["BodyText"]))
        story.append(_safe_paragraph(f"Fictional message: {item.get('body', '')}", styles["BodyText"]))
        warnings = item.get("warnings", [])
        if isinstance(warnings, (list, tuple)):
            warning_text = "; ".join(str(warning) for warning in warnings)
        else:
            warning_text = str(warnings)
        story.append(_safe_paragraph(f"Annotated warning signs: {warning_text}", styles["BodyText"]))
        story.append(_safe_paragraph(f"Recommended response: {item.get('response', '')}", styles["BodyText"]))
        story.append(Spacer(1, 6))

    remaining_sections = [
        ("Security Recommendations", "Use MFA, email and DNS filtering, endpoint protection, correctly configured TLS, network monitoring, least privilege and centralised logging. Employees should verify sender domains and unusual payment requests independently, avoid sharing passwords/OTPs, and report suspicious messages through approved channels."),
        ("Limitations", "TShark must be installed for PCAP analysis. Captures may be partial, malformed or lack protocol fields. IP addresses are sanitised, which limits endpoint-level interpretation. TLS application payloads are not decrypted. Synthetic data is not experimental evidence. Phishing heuristics can produce false positives and false negatives and cannot establish sender legitimacy."),
        ("Conclusion", "The toolkit links technical safeguards with employee awareness: authorised packet observations explain what network controls can reveal, while cautious verification and reporting help people respond to social engineering. Neither packet metadata nor a heuristic score replaces sound security controls and human review."),
        ("References", "Wireshark User's Guide and Display Filter Reference; NIST Cybersecurity Framework 2.0; CISA guidance on phishing recognition and reporting; OWASP TLS Cheat Sheet; Python, Pandas, Streamlit and ReportLab documentation."),
    ]
    for heading, text in remaining_sections:
        story.append(Paragraph(heading, styles["Heading1"]))
        story.append(Paragraph(text, styles["BodyText"]))
        story.append(Spacer(1, 7))

    doc.build(story)
    return str(output_path)
