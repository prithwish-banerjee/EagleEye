from pathlib import Path

from streamlit.testing.v1 import AppTest


APP_PATH = Path(__file__).resolve().parents[1] / "app.py"
PAGE_NAMES = [
    "Dashboard",
    "Network Traffic Analysis",
    "HTTP vs HTTPS Analysis",
    "Phishing Message Analyzer",
    "Phishing Awareness Training",
    "Security Recommendations",
    "Project Report and Evidence",
]


def test_navigation_renders_all_pages_without_exceptions():
    app = AppTest.from_file(str(APP_PATH), default_timeout=20).run()
    assert not app.exception

    navigation = app.sidebar.radio[0]
    for page_name in PAGE_NAMES:
        navigation.set_value(page_name).run()
        assert not app.exception, f"Navigation to {page_name} raised an exception"
