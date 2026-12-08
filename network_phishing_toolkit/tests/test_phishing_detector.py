from modules.phishing_detector import analyse_message, load_mock_messages


def test_mock_messages_exist():
    messages = load_mock_messages()
    assert len(messages) == 3


def test_password_request_is_high_or_medium_risk():
    result = analyse_message(
        "URGENT: verify your password within 24 hours at "
        "http://secure-login.example.xyz"
    )
    assert result["score"] >= 35
    assert result["classification"] in ("Medium Risk", "High Risk")
    assert any("Password" in item["warning"] for item in result["findings"])


def test_sender_and_link_domains_are_reported_as_unverified_difference():
    result = analyse_message(
        "From: Support Team <help@trusted.example>\n"
        "Please review this notice at http://secure-login.other.example.test."
    )

    warnings = [item["warning"] for item in result["findings"]]
    assert "Sender and link domains differ" in warnings
    assert "Unencrypted HTTP link" in warnings
    assert result["sender_domains"] == ["trusted.example"]
    assert result["url_domains"] == ["secure-login.other.example.test"]
    assert "not definitive proof" in result["disclaimer"]
