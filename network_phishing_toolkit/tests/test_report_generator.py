import pandas as pd

from modules.report_generator import (
    build_observation_rows, generate_project_report,
)
from modules.phishing_detector import load_mock_messages


def test_report_uses_supplied_traffic_and_generates_pdf(tmp_path, monkeypatch):
    traffic = pd.DataFrame({
        "packet_number": ["1", "2", "3", "4"],
        "timestamp": ["0.1", "0.2", "0.3", "0.4"],
        "source_ip": ["192.168.10.14"] * 4,
        "destination_ip": ["203.0.113.50"] * 4,
        "source_port": ["53000", "53001", "53002", "53003"],
        "destination_port": ["53", "443", "80", "443"],
        "protocol": ["DNS", "TCP", "HTTP", "HTTPS/TLS"],
        "dns_query": ["lab.example.test", "", "", ""],
        "http_method": ["", "", "GET", ""],
        "http_status": ["", "", "200", ""],
        "tls_handshake": ["", "", "", "1"],
    })
    traffic.attrs["capture_type"] = "actual"
    traffic.attrs["capture_status"] = "Actual uploaded capture parsed locally with TShark"

    def unexpected_sample():
        raise AssertionError("The supplied traffic dataframe must be used.")

    monkeypatch.setattr("modules.report_generator.load_sample_traffic", unexpected_sample)
    observations = build_observation_rows(traffic, "actual")
    output = tmp_path / "actual-report.pdf"

    report_path = generate_project_report(
        output, traffic=traffic, phishing_examples=load_mock_messages(),
    )

    assert report_path == str(output)
    assert output.read_bytes().startswith(b"%PDF")
    assert len(observations) >= 5
    assert "lab.example.test" in observations[0][1]
    assert "GET" in observations[2][1]
    assert "1" in observations[3][1]
    assert "192.168.10.14" not in output.read_bytes().decode("latin1")


def test_observation_rows_state_when_protocol_fields_are_absent():
    observations = build_observation_rows(pd.DataFrame(), "actual")

    assert len(observations) == 5
    assert all(row[1] for row in observations)
    assert "No DNS" in observations[0][1]
    assert "no packet rows" in observations[4][1].lower()
