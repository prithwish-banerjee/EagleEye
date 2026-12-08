from pathlib import Path
from io import StringIO
import ipaddress
import os
import shutil
import subprocess
import pandas as pd

from config import DATA_DIR
from modules.protocol_detector import protocol_label


PACKET_COLUMNS = [
    "packet_number", "timestamp", "source_ip", "destination_ip",
    "source_port", "destination_port", "udp_source_port",
    "udp_destination_port", "protocol", "protocol_stack", "dns_query",
    "dns_response", "http_method", "http_status", "http_host",
    "http_uri", "tcp_syn", "tcp_ack", "tls_handshake", "tls_version",
    "source_file", "capture_status",
]

TSHARK_FIELDS = [
    "frame.number", "frame.time_relative", "ip.src", "ip.dst",
    "ipv6.src", "ipv6.dst",
    "tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport",
    "_ws.col.Protocol", "frame.protocols", "dns.qry.name",
    "dns.flags.response", "http.request.method", "http.response.code",
    "http.host", "http.request.uri", "tcp.flags.syn", "tcp.flags.ack",
    "tls.handshake.type", "tls.handshake.version",
]

TSHARK_COLUMNS = [
    "packet_number", "timestamp", "source_ip", "destination_ip",
    "ipv6_source", "ipv6_destination", "source_port", "destination_port",
    "udp_source_port", "udp_destination_port", "protocol", "protocol_stack",
    "dns_query", "dns_response", "http_method", "http_status", "http_host",
    "http_uri", "tcp_syn", "tcp_ack", "tls_handshake", "tls_version",
]


class PacketAnalysisError(RuntimeError):
    """Raised when an uploaded capture cannot be analysed as packet data."""


def sanitise_ip(value):
    if pd.isna(value):
        return ""
    value = str(value)
    if not value.strip():
        return ""
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return "[sanitized]"
    if address.version == 4:
        parts = value.split(".")
        return f"{parts[0]}.{parts[1]}.xxx.xxx"
    return "[sanitized IPv6]"


def load_sample_traffic():
    path = DATA_DIR / "sample_traffic.csv"
    frame = pd.read_csv(path)
    frame["source_ip"] = frame["source_ip"].map(sanitise_ip)
    frame["destination_ip"] = frame["destination_ip"].map(sanitise_ip)
    frame["capture_status"] = "Synthetic demonstration data; not a captured trace"
    frame["source_file"] = path.name
    frame.attrs["capture_type"] = "synthetic"
    frame.attrs["capture_status"] = "Synthetic demonstration data; not a captured trace"
    return frame


def analyse_pcap(pcap_path):
    """Analyse an uploaded capture with TShark; never substitute sample traffic."""
    tshark = shutil.which("tshark")
    if not tshark and os.name == "nt":
        install_path = Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
        candidate = install_path / "Wireshark" / "tshark.exe"
        if candidate.is_file():
            tshark = str(candidate)
    if not tshark:
        raise PacketAnalysisError(
            "TShark was not found. Install Wireshark with TShark enabled and ensure "
            "tshark is available on PATH or in its standard Windows install location; "
            "no synthetic traffic was substituted."
        )
    tshark = str(Path(tshark).resolve())

    capture = Path(pcap_path)
    if not capture.is_file():
        raise PacketAnalysisError(f"Capture file not found: {capture}")

    command = [
        tshark, "-r", str(capture), "-T", "fields",
        "-E", "header=y", "-E", "separator=,", "-E", "quote=d",
    ]
    for field in TSHARK_FIELDS:
        command.extend(["-e", field])

    try:
        result = subprocess.run(
            command, capture_output=True, text=True, timeout=60, check=True,
        )
    except subprocess.TimeoutExpired as error:
        raise PacketAnalysisError(
            "TShark timed out while reading the capture. Try a smaller capture file."
        ) from error
    except subprocess.CalledProcessError as error:
        detail = (error.stderr or "").strip()
        message = "TShark could not parse the capture."
        if detail:
            message = f"{message} {detail}"
        raise PacketAnalysisError(message) from error
    except OSError as error:
        raise PacketAnalysisError(f"Could not run TShark: {error}") from error

    try:
        if not result.stdout.strip():
            frame = pd.DataFrame(columns=PACKET_COLUMNS[:-2])
        else:
            frame = pd.read_csv(
                StringIO(result.stdout), dtype=str, keep_default_na=False,
                na_filter=False,
            )
            if frame.empty:
                frame = pd.DataFrame(columns=PACKET_COLUMNS[:-2])
            else:
                if len(frame.columns) != len(TSHARK_FIELDS):
                    raise PacketAnalysisError(
                        "TShark returned an unexpected number of packet fields."
                    )
                frame.columns = TSHARK_COLUMNS
                frame["source_ip"] = frame["source_ip"].where(
                    frame["source_ip"].str.strip().ne(""), frame.pop("ipv6_source"),
                )
                frame["destination_ip"] = frame["destination_ip"].where(
                    frame["destination_ip"].str.strip().ne(""),
                    frame.pop("ipv6_destination"),
                )
                frame["protocol"] = frame.apply(protocol_label, axis=1)
                frame["source_ip"] = frame["source_ip"].map(sanitise_ip)
                frame["destination_ip"] = frame["destination_ip"].map(sanitise_ip)
    except (pd.errors.ParserError, pd.errors.EmptyDataError, UnicodeError) as error:
        raise PacketAnalysisError(f"Could not parse TShark packet output: {error}") from error

    status = "Actual uploaded capture parsed locally with TShark"
    frame["source_file"] = capture.name
    frame["capture_status"] = status
    frame.attrs["capture_type"] = "actual"
    frame.attrs["capture_status"] = status
    frame.attrs["source_file"] = capture.name
    return frame
