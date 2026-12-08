import pandas as pd
import streamlit as st


def render():
    st.title("Security Recommendations")
    technical = pd.DataFrame([
        ["Multi-factor authentication", "Adds a second factor, limiting account misuse after credential exposure."],
        ["Email filtering", "Reduces malicious and bulk-unwanted messages before employee interaction."],
        ["DNS filtering", "Blocks access to known malicious domains and reduces command paths."],
        ["Endpoint protection", "Detects malicious files, processes and unsafe browser activity."],
        ["TLS encryption", "Protects application content and integrity on supported connections."],
        ["Network monitoring", "Provides visibility into unusual traffic patterns and incidents."],
        ["Firewall configuration", "Restricts unnecessary network connections and exposed services."],
        ["Regular software updates", "Removes known vulnerabilities and reduces exploit risk."],
        ["Least-privilege access", "Limits damage if an account or endpoint is compromised."],
        ["Security logging", "Supports investigation, accountability and incident response."],
    ], columns=["Technical safeguard", "How it reduces risk"])
    st.subheader("Technical safeguards")
    st.table(technical)

    employee = pd.DataFrame([
        ["Verify sender identity", "Prevents acceptance of a false organisation or colleague."],
        ["Avoid unexpected links", "Reduces exposure to counterfeit login and malware pages."],
        ["Never share passwords or OTPs", "Keeps authenticators and accounts under the employee's control."],
        ["Report suspicious messages", "Enables blocking and protects other users."],
        ["Verify unusual payment requests", "Uses an independent path to prevent business email compromise."],
        ["Avoid unexpected attachments", "Reduces malware and unsafe document risk."],
        ["Participate in awareness training", "Improves recognition and consistent reporting."],
    ], columns=["Employee safeguard", "How it reduces risk"])
    st.subheader("Employee safeguards")
    st.table(employee)


if __name__ == "__main__":
    render()
