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

st.sidebar.title("Security Toolkit")
st.sidebar.caption("Defensive Cybersecurity Education")

navigation = st.navigation(
    [
        st.Page("pages/dashboard.py", title="Dashboard", default=True),
        st.Page("pages/traffic_analysis.py", title="Network Traffic Analysis"),
        st.Page("pages/http_https.py", title="HTTP vs HTTPS Analysis"),
        st.Page("pages/phishing_analyzer.py", title="Phishing Message Analyzer"),
        st.Page("pages/awareness_training.py", title="Phishing Awareness Training"),
        st.Page("pages/recommendations.py", title="Security Recommendations"),
        st.Page("pages/project_report.py", title="Project Report and Evidence"),
    ]
)
navigation.run()
