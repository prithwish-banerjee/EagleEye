import pandas as pd
import streamlit as st

from config import DATA_DIR


def render():
    st.title("HTTP vs HTTPS Analysis")
    st.warning("This comparison uses labelled demonstration metadata; HTTPS traffic is not decrypted.")

    comparison = pd.DataFrame([
        ["Protocol", "HTTP", "HTTPS / TLS"],
        ["Default port", "80", "443"],
        ["Encryption", "None", "TLS encryption"],
        ["Visible metadata", "IPs, ports, timing, HTTP headers and content", "IPs, ports, timing and size; more metadata may be visible"],
        ["Application content", "Readable without additional access", "Encrypted application content"],
        ["Security implication", "Susceptible to inspection and modification", "Protects content and integrity with valid TLS"],
    ], columns=["Feature", "HTTP", "HTTPS"])
    st.table(comparison)

    col1, col2 = st.columns(2)
    col1.error("**HTTP:** request methods, URLs, cookies and form content may be readable.")
    col2.success("**HTTPS:** application content is protected by TLS, although visible network metadata remains.")
    st.info("HTTPS does not hide all network activity. DNS, IP routing information, timing and packet sizes may still be observable.")

    st.subheader("Demonstration HTTP metadata")
    st.dataframe(pd.read_csv(DATA_DIR / "sample_http.csv"), use_container_width=True)
    st.subheader("Demonstration TLS metadata")
    st.dataframe(pd.read_csv(DATA_DIR / "sample_tls.csv"), use_container_width=True)


if __name__ == "__main__":
    render()
