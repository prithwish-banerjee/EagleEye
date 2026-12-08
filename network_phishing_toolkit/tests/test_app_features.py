from pathlib import Path

from streamlit.testing.v1 import AppTest

from modules import report_generator


APP_PATH = Path(__file__).resolve().parents[1] / "app.py"
PAGE_PATHS = {
    "Phishing Message Analyzer": "pages/phishing_analyzer.py",
    "Phishing Awareness Training": "pages/awareness_training.py",
    "Project Report and Evidence": "pages/project_report.py",
}


def _open_page(page_name):
    app = AppTest.from_file(str(APP_PATH), default_timeout=20).run()
    app.switch_page(PAGE_PATHS[page_name]).run()
    assert not app.exception
    return app


def test_phishing_analyser_submits_offline_message():
    app = _open_page("Phishing Message Analyzer")
    app.text_area[0].set_value(
        "From: Support <help@trusted.example>\n"
        "Urgent: verify your password at http://secure-login.other.example.test"
    )
    next(button for button in app.button if button.label == "Analyse message").click().run()

    assert not app.exception
    assert any("Overall risk score" in metric.label for metric in app.metric)


def test_awareness_quiz_accepts_submission():
    app = _open_page("Phishing Awareness Training")
    for question in app.radio:
        question.set_value(question.options[0])
    next(button for button in app.button if button.label == "Submit quiz").click().run()

    assert not app.exception
    assert any("Final score" in metric.label for metric in app.metric)


def test_report_page_generates_report_in_temporary_location(tmp_path, monkeypatch):
    original_generator = report_generator.generate_project_report
    report_file = tmp_path / "ui-report.pdf"

    def generate_report(output_path, traffic=None, phishing_examples=None):
        return original_generator(
            report_file, traffic=traffic, phishing_examples=phishing_examples,
        )

    monkeypatch.setattr(report_generator, "generate_project_report", generate_report)
    app = _open_page("Project Report and Evidence")
    next(button for button in app.button if button.label == "Generate project report").click().run()

    assert not app.exception
    assert report_file.read_bytes().startswith(b"%PDF")
