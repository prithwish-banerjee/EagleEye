import streamlit as st


QUESTIONS = [
    ("Which sender detail deserves the most attention?", [
        "The colour of the email logo", "A mismatched or unfamiliar reply domain",
        "The number of paragraphs", "The time the message was sent"], 1,
     "A domain that differs from the organisation's official domain is a key indicator."),
    ("HTTPS proves that...", [
        "The website is operated by a legitimate organisation",
        "The link is safe to click", "The TLS connection is encrypted",
        "The page contains no malware"], 2,
     "HTTPS encrypts the connection; it does not prove the website owner or content is trustworthy."),
    ("Why are urgent requests risky?", [
        "They can pressure people to skip verification",
        "They always contain malware", "They use invalid TLS",
        "They reduce network speed"], 0,
     "Urgency is a common social-engineering tactic."),
    ("What should you do with an unknown attachment?", [
        "Open it immediately", "Rename the file", "Verify it through an official channel",
        "Forward it to colleagues"], 2,
     "Unexpected attachments should be verified independently and reported."),
    ("A legitimate IT team asks for your password. What do you do?", [
        "Send it privately", "Decline and verify through an official channel",
        "Post it in a ticket", "Send it only over HTTPS"], 1,
     "Passwords and OTP codes should never be shared."),
    ("MFA primarily adds...", [
        "A second factor of authentication", "More DNS records",
        "Packet encryption", "A faster browser"], 0,
     "MFA requires another verification factor in addition to the primary credential."),
    ("How should a suspicious email be reported?", [
        "Reply to the sender", "Use the organisation's official reporting process",
        "Delete it without telling anyone", "Forward it to every employee"], 1,
     "Use the organisation's approved reporting channel and preserve evidence."),
    ("Before following a link, you should...", [
        "Hover and verify the destination", "Trust any green symbol",
        "Disable antivirus", "Ignore the sender"], 0,
     "Independent destination checks help identify deceptive domains."),
    ("Social engineering targets...", [
        "Human trust and behaviour", "Only encrypted packets",
        "Only outdated routers", "Only DNS servers"], 0,
     "Social engineering manipulates people rather than relying only on technical exploits."),
    ("An unusual payment request should be...", [
        "Paid quickly", "Verified through a known official contact",
        "Forwarded outside the organisation", "Ignored but not reported"], 1,
     "Verify unusual financial requests using independently confirmed contact details."),
]


def render():
    st.title("Phishing Awareness Training")
    st.info("Do not reveal quiz answers until you submit all responses.")

    answers = []
    for index, (question, options, correct, explanation) in enumerate(QUESTIONS):
        answers.append(st.radio(f"{index + 1}. {question}", options, key=f"q{index}",
                                index=None))

    if st.button("Submit quiz", type="primary"):
        if any(answer is None for answer in answers):
            st.warning("Answer every question before submitting.")
            return
        score = sum(answer == QUESTIONS[index][1][QUESTIONS[index][2]]
                    for index, answer in enumerate(answers))
        percentage = round(score / len(QUESTIONS) * 100)
        st.metric("Final score", f"{score} / {len(QUESTIONS)}", f"{percentage}%")
        if percentage >= 80:
            st.success("Strong awareness: continue verifying requests through official channels.")
        elif percentage >= 60:
            st.warning("Developing awareness: review the explanations and remain cautious.")
        else:
            st.error("Additional awareness training is recommended.")
        for index, answer in enumerate(answers):
            question, options, correct, explanation = QUESTIONS[index]
            if answer == options[correct]:
                st.success(f"{index + 1}. Correct — {explanation}")
            else:
                st.error(f"{index + 1}. Correct answer: {options[correct]} — {explanation}")


if __name__ == "__main__":
    render()
