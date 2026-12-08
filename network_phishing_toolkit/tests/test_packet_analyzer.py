import csv
import os
from pathlib import Path
import subprocess
from io import StringIO
from types import SimpleNamespace

import pandas as pd
import pytest

from modules.packet_analyzer import (
    PACKET_COLUMNS, TSHARK_FIELDS, PacketAnalysisError, analyse_pcap,
    load_sample_traffic, sanitise_ip,
)


def test_load_sample_traffic():
    frame = load_sample_traffic()
    assert len(frame) >= 20
    assert "protocol" in frame.columns


def test_ip_sanitisation():
    assert sanitise_ip("192.168.10.14") == "192.168.xxx.xxx"
    assert sanitise_ip("203.0.113.50") == "203.0.xxx.xxx"
    assert sanitise_ip("2001:4860:4860::8888") == "[sanitized IPv6]"
    assert sanitise_ip("") == ""


def _tshark_csv(values):
    output = StringIO()
    writer = csv.writer(output)
    writer.writerow(TSHARK_FIELDS)
    if values and isinstance(values[0], list):
        writer.writerows(values)
    else:
        writer.writerow(values)
    return output.getvalue()


def test_analyse_pcap_parses_protocol_fields_and_sanitises_ips(tmp_path, monkeypatch):
    capture = tmp_path / "authorised.pcap"
    capture.write_bytes(b"test fixture, not a packet capture")
    values = [""] * len(TSHARK_FIELDS)
    observed_fields = {
        "frame.number": "1",
        "frame.time_relative": "0.125",
        "ipv6.src": "2001:4860:4860::1111",
        "ipv6.dst": "2001:4860:4860::8888",
        "tcp.srcport": "53123",
        "tcp.dstport": "443",
        "_ws.col.Protocol": "TLSv1.3",
        "frame.protocols": "eth:ethertype:ipv6:tcp:tls",
        "tcp.flags.syn": "0",
        "tcp.flags.ack": "1",
        "tls.handshake.type": "1",
        "tls.handshake.version": "0x0304",
    }
    for field, value in observed_fields.items():
        values[TSHARK_FIELDS.index(field)] = value
    commands = []

    def run_tshark(command, **kwargs):
        commands.append(command)
        return SimpleNamespace(stdout=_tshark_csv(values))

    monkeypatch.setattr("modules.packet_analyzer.shutil.which", lambda _: "tshark")
    monkeypatch.setattr(
        "modules.packet_analyzer.subprocess.run",
        run_tshark,
    )

    frame = analyse_pcap(capture)

    assert Path(commands[0][0]).is_absolute()
    assert frame.loc[0, "protocol"] == "HTTPS/TLS"
    assert frame.loc[0, "source_ip"] == "[sanitized IPv6]"
    assert frame.loc[0, "destination_ip"] == "[sanitized IPv6]"
    assert frame.loc[0, "tls_handshake"] == "1"
    assert frame.attrs["capture_type"] == "actual"
    assert "synthetic" not in frame.loc[0, "capture_status"].lower()


def test_analyse_pcap_returns_empty_capture_without_sample_fallback(tmp_path, monkeypatch):
    capture = tmp_path / "empty.pcap"
    capture.write_bytes(b"test fixture")
    monkeypatch.setattr("modules.packet_analyzer.shutil.which", lambda _: "tshark")
    monkeypatch.setattr(
        "modules.packet_analyzer.subprocess.run",
        lambda *args, **kwargs: SimpleNamespace(stdout=",".join(TSHARK_FIELDS) + "\n"),
    )

    frame = analyse_pcap(capture)

    assert frame.empty
    assert "protocol" in frame.columns
    assert frame.attrs["capture_type"] == "actual"
    assert len(frame.columns) == len(PACKET_COLUMNS)


@pytest.mark.skipif(os.name != "nt", reason="Windows install-path fallback")
def test_analyse_pcap_uses_standard_windows_install_path(tmp_path, monkeypatch):
    capture = tmp_path / "capture.pcap"
    capture.write_bytes(b"test fixture")
    tshark = tmp_path / "Wireshark" / "tshark.exe"
    tshark.parent.mkdir()
    tshark.write_bytes(b"test executable")
    monkeypatch.setenv("ProgramFiles", str(tmp_path))
    monkeypatch.setattr("modules.packet_analyzer.shutil.which", lambda _: None)
    commands = []

    def run_tshark(command, **kwargs):
        commands.append(command)
        return SimpleNamespace(stdout=",".join(TSHARK_FIELDS) + "\n")

    monkeypatch.setattr("modules.packet_analyzer.subprocess.run", run_tshark)

    frame = analyse_pcap(capture)

    assert Path(commands[0][0]) == tshark.resolve()
    assert frame.empty


def test_analyse_pcap_identifies_dns_http_and_unsupported_protocols(tmp_path, monkeypatch):
    capture = tmp_path / "protocols.pcap"
    capture.write_bytes(b"test fixture")
    rows = []
    for packet_number, protocol, stack in (
        ("1", "DNS", "eth:ethertype:ip:udp:dns"),
        ("2", "HTTP", "eth:ethertype:ip:tcp:http"),
        ("3", "IGMP", "eth:ethertype:ip:igmp"),
    ):
        values = [""] * len(TSHARK_FIELDS)
        values[TSHARK_FIELDS.index("frame.number")] = packet_number
        values[TSHARK_FIELDS.index("_ws.col.Protocol")] = protocol
        values[TSHARK_FIELDS.index("frame.protocols")] = stack
        rows.append(values)
    rows[0][TSHARK_FIELDS.index("dns.qry.name")] = "lab.example.test"
    rows[1][TSHARK_FIELDS.index("http.request.method")] = "GET"
    monkeypatch.setattr("modules.packet_analyzer.shutil.which", lambda _: "tshark")
    monkeypatch.setattr(
        "modules.packet_analyzer.subprocess.run",
        lambda *args, **kwargs: SimpleNamespace(stdout=_tshark_csv(rows)),
    )

    frame = analyse_pcap(capture)

    assert frame["protocol"].tolist() == ["DNS", "HTTP", "Other"]
    assert frame.loc[0, "dns_query"] == "lab.example.test"
    assert frame.loc[1, "http_method"] == "GET"


def test_analyse_pcap_surfaces_tshark_errors_without_synthetic_data(tmp_path, monkeypatch):
    capture = tmp_path / "broken.pcap"
    capture.write_bytes(b"not a capture")
    monkeypatch.setattr("modules.packet_analyzer.shutil.which", lambda _: "tshark")

    def fail(*args, **kwargs):
        raise subprocess.CalledProcessError(2, args[0], stderr="unsupported capture format")

    monkeypatch.setattr("modules.packet_analyzer.subprocess.run", fail)
    with pytest.raises(PacketAnalysisError, match="unsupported capture format"):
        analyse_pcap(capture)


def test_analyse_pcap_requires_tshark(tmp_path, monkeypatch):
    capture = tmp_path / "capture.pcap"
    capture.write_bytes(b"test fixture")
    monkeypatch.setenv("ProgramFiles", str(tmp_path))
    monkeypatch.setattr("modules.packet_analyzer.shutil.which", lambda _: None)

    with pytest.raises(PacketAnalysisError, match="no synthetic traffic was substituted"):
        analyse_pcap(capture)
