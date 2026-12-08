from pathlib import Path

from streamlit.testing.v1 import AppTest


APP_PATH = Path(__file__).resolve().parents[1] / "app.py"
PAGES = {
    "pages/dashboard.py": "Security Operations Overview",
    "pages/traffic_analysis.py": "Network Traffic Analysis",
    "pages/http_https.py": "HTTP vs HTTPS Analysis",
    "pages/phishing_analyzer.py": "Phishing Message Analyzer",
    "pages/awareness_training.py": "Phishing Awareness Training",
    "pages/recommendations.py": "Security Recommendations",
    "pages/project_report.py": "Project Report and Evidence",
}


def test_navigation_renders_all_pages_without_exceptions():
    app = AppTest.from_file(str(APP_PATH), default_timeout=20).run()
    assert not app.exception
    assert app.title[0].value == PAGES["pages/dashboard.py"]

    for page_path, title in PAGES.items():
        app.switch_page(page_path).run()
        assert not app.exception, f"Navigation to {page_path} raised an exception"
        assert app.title[0].value == title
