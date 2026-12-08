# Network Traffic, HTTPS and Phishing Awareness Toolkit

A defensive college-level cybersecurity project built with Python and Streamlit. It analyses labelled packet data, compares HTTP and HTTPS visibility, explains Wireshark filters, analyses fictional phishing messages and provides employee awareness training.

## Features

- Professional cyber-security dashboard
- Synthetic sample packet data and optional uploaded PCAP/PCAPNG analysis
- Protocol distribution and traffic timeline charts
- HTTP and HTTPS comparison
- Transparent 0–100 phishing risk engine
- Exactly three fictional phishing scenarios
- 10-question awareness quiz
- Security recommendations
- Downloadable awareness poster and project report PDFs

## Technology

Python 3.11, Streamlit, Pandas, Plotly, ReportLab, Matplotlib, TShark/PyShark and Scapy.

## Windows installation

Open PowerShell in the project root:

```powershell
cd "C:\Users\Koushik Khan\projects\websecurity mini project"
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r network_phishing_toolkit\requirements.txt
```

If PowerShell blocks activation:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

## Run

```powershell
cd "C:\Users\Koushik Khan\projects\websecurity mini project"
.\.venv\Scripts\Activate.ps1
streamlit run network_phishing_toolkit\app.py
```

Open the URL shown by Streamlit, normally `http://localhost:8501`.

## TShark and Wireshark

Install Wireshark from the official installer and enable TShark. TShark is optional: the application loads the included synthetic CSV data if it is unavailable.

Verify:

```powershell
tshark --version
```

After installing Wireshark, close and reopen VS Code or add the Wireshark installation directory to `PATH` if TShark is not detected.

## Using sample traffic

Open **Network Traffic Analysis** and select **Included sample traffic**. CSV values are synthetic demonstration data, not captured evidence. The dashboard and PDF label that provenance.

## Uploading a PCAP

Open **Network Traffic Analysis**, choose **Upload PCAP/PCAPNG**, and select a capture created only from traffic you own or are authorised to inspect. IP addresses are sanitised before display. TShark must be installed and available on `PATH`; an unavailable parser or malformed capture produces an explicit error and never substitutes synthetic records.

For evidence from a controlled local test:

1. Capture only on loopback or a network/interface you control and are authorised to inspect.
2. Start a local HTTP test server: `python -m http.server 8000`.
3. Open `http://localhost:8000` in a browser and capture the request.
4. For HTTPS, use a local HTTPS test endpoint or an approved test site on an authorised interface.
5. Use the `dns`, `tcp`, `http` and `tls` display filters to inspect queries, handshakes, requests and TLS setup.
6. Stop capture promptly, record what was actually observed, and redact private identifiers before sharing screenshots.

Do not intercept third-party private traffic or attempt to decrypt third-party HTTPS. The application does not create screenshots or claim that a test was captured.

## Tests

```powershell
python -m pytest network_phishing_toolkit\tests -q
```

## Generate reports

Open **Project Report and Evidence**, generate the awareness poster or project report, and use the download button. If a traffic dataframe is available, the report uses its protocol counts and packet fields; otherwise it explicitly labels the included sample as synthetic. It includes a protocol chart, an observation table, sanitised packet details, HTTP/HTTPS comparison and a blank evidence log, not fabricated results or screenshots.

## Wireshark evidence checklist

| Evidence | Display filter | Record |
|---|---|---|
| DNS query | `dns` | Query name, response visibility and packet numbers |
| TCP handshake | `tcp` | SYN, SYN-ACK, ACK visibility and capture gaps |
| HTTP request | `http` | Visible method, host/path and response status |
| TLS handshake | `tls` | ClientHello/ServerHello metadata; payload remains encrypted |
| HTTP/HTTPS comparison | `tcp.port == 80` and `tcp.port == 443` | Observed fields and limitations; ports alone do not prove protocol |

For each real screenshot, record the capture time, interface, filter, authorised test action, packet numbers, observed fields, filename and redactions. Leave observations blank until measured.

## Screenshots

Use the application navigation to capture a screenshot of each page for your demonstration. Do not include private IP addresses or real message content.

## Limitations

- Synthetic CSV data is not experimental packet evidence.
- TShark availability determines real PCAP support; failures are reported rather than replaced with synthetic traffic.
- TLS payloads are not decrypted.
- Packet fields vary by capture format.
- Rule-based phishing detection can produce false positives and negatives.

## Ethics

This project is defensive and educational. Never collect credentials, send fictional messages to real users, create credential-harvesting pages, perform unauthorised scanning or capture third-party traffic.
