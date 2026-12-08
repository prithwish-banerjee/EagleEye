import pandas as pd

from pages.dashboard import dashboard_metrics


def test_dashboard_metrics_handles_empty_and_missing_protocol_frames():
    assert dashboard_metrics(pd.DataFrame()) == {
        "total": 0, "dns": 0, "tcp": 0, "http": 0, "tls": 0,
    }


def test_dashboard_metrics_counts_supplied_protocols_without_boolean_dataframe():
    frame = pd.DataFrame({
        "protocol": ["DNS", "TCP", "HTTP", "HTTPS/TLS", None],
    })

    assert dashboard_metrics(frame) == {
        "total": 5, "dns": 1, "tcp": 1, "http": 1, "tls": 1,
    }


def test_dashboard_metrics_uses_synthetic_fallback_only_for_missing_frame():
    metrics = dashboard_metrics(None)

    assert metrics["total"] > 0
    assert metrics["dns"] > 0
