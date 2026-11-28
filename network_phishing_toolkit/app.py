import streamlit as st

st.set_page_config(
    page_title="Network & Phishing Awareness Toolkit",
    page_icon="shield",
    layout="wide",
)

st.markdown(
    """
    <style>
    .stApp { background: #08111F; color: #E6EDF7; }
    [data-testid="stSidebar"] { background: #0D1928; }
    [data-testid="stMetric"], .security-card {
        background: #101C2C; border: 1px solid #1E3553;
        border-radius: 12px; padding: 16px;
    }
    .block-container { padding-top: 1.5rem; }
    h1, h2, h3 { color: #E6EDF7; }
    </style>
    """,
    unsafe_allow_html=True,
)

from pages import (
    dashboard,
    traffic_analysis,
    http_https,
    phishing_analyzer,
    awareness_training,
    recommendations,
    project_report,
)

PAGES = {
    "Dashboard": dashboard,
    "Network Traffic Analysis": traffic_analysis,
    "HTTP vs HTTPS Analysis": http_https,
    "Phishing Message Analyzer": phishing_analyzer,
    "Phishing Awareness Training": awareness_training,
    "Security Recommendations": recommendations,
    "Project Report and Evidence": project_report,
}

st.sidebar.title("Security Toolkit")
st.sidebar.caption("Defensive Cybersecurity Education")
selection = st.sidebar.radio("Navigation", list(PAGES), label_visibility="collapsed")
PAGES[selection].render()
