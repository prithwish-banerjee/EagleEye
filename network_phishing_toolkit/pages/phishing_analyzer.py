import streamlit as st

from modules.phishing_detector import analyse_message, load_mock_messages


def render():
    st.title("Phishing Message Analyzer")
    st.caption("Defensive rule-based analysis. Indicators are not definitive proof.")

    examples = load_mock_messages()
    example_titles = [item["title"] for item in examples]
    selected = st.selectbox("Load a fictional example", ["Paste my own"] + example_titles)

    default_text = ""
    if selected != "Paste my own":
        item = next(item for item in examples if item["title"] == selected)
        default_text = f"{item['sender']}\n\n{item['body']}"

    message = st.text_area("Fictional email or message", value=default_text, height=220)
    if st.button("Analyse message", type="primary"):
        if not message.strip():
            st.warning("Enter a fictional message to analyse.")
            return
        result = analyse_message(message)
        st.metric("Overall risk score", f"{result['score']} / 100")
        classification = result["classification"]
        if classification == "High Risk":
            st.error(classification)
        elif classification == "Medium Risk":
            st.warning(classification)
        else:
            st.success(classification)

        st.subheader("Detected warning signs")
        if result["findings"]:
            for finding in result["findings"]:
                st.markdown(f"**{finding['warning']}**")
                st.caption(finding["explanation"])
        else:
            st.write("No automated warning signs detected.")
        if result["sender_domains"]:
            st.caption("Parsed sender domain(s): " + ", ".join(result["sender_domains"]))
        if result["url_domains"]:
            st.caption(
                "Parsed link hostname(s): " + ", ".join(result["url_domains"])
                + ". Domain ownership is not verified by this offline analyser."
            )

        st.subheader("Recommended user action")
        st.markdown(
            "- Do not enter passwords or OTP codes.\n"
            "- Verify the sender through an official channel found independently.\n"
            "- Do not open unexpected attachments or links.\n"
            "- Report the message to the IT or security team."
        )
        st.caption(result["disclaimer"])

    st.divider()
    st.subheader("Exactly three fictional training examples")
    for item in examples:
        with st.expander(item["title"]):
            st.markdown(f"**From:** {item['sender']}")
            st.code(item["body"], language="text")
            st.markdown("**Annotated warning signs**")
            for warning in item["warnings"]:
                st.markdown(f"- {warning}")
            st.markdown("**Correct employee response**")
            st.write(item["response"])


if __name__ == "__main__":
    render()
