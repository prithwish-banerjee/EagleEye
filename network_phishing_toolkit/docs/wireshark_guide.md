# Wireshark Display Filter Guide

Wireshark display filters filter what is shown after packets have been captured. They are not capture filters.

| Filter | Purpose | Example |
|---|---|---|
| `dns` | Show DNS protocol packets | Inspect a domain-name lookup |
| `tcp` | Show TCP packets | Review connection activity |
| `http` | Show HTTP packets | Inspect readable HTTP metadata |
| `tls` | Show TLS packets | Inspect handshake metadata |
| `tcp.port == 443` | Show TCP traffic on port 443 | Review HTTPS-oriented traffic |
| `tcp.port == 80` | Show TCP traffic on port 80 | Review HTTP traffic |
| `dns.qry.name` | Show DNS query names | Find which names were queried |
| `tls.handshake.type == 1` | Show TLS ClientHello packets | Identify TLS setup |
| `ip.addr == 192.168.1.1` | Show traffic involving an address | Review authorised traffic only |

## Safe workflow

1. Capture only traffic you own or are authorised to inspect.
2. Select a relevant packet.
3. Expand the protocol layers in the packet details pane.
4. Inspect metadata that is visible for the current protocol.
5. Do not attempt to decrypt third-party TLS traffic.
6. Redact private IP addresses, hostnames and identifying details.
7. Export only the sanitised packet subset.

## Authorised local experiment

1. Choose the loopback interface or another interface/network you control and are authorised to capture.
2. For HTTP, start a local test server with `python -m http.server 8000` and visit `http://localhost:8000`.
3. For HTTPS, use a local HTTPS test endpoint or an approved test site on an authorised interface. Do not intercept or decrypt third-party TLS.
4. Capture one controlled DNS lookup through an authorised resolver, a new TCP connection, an HTTP request and an HTTPS/TLS handshake. Stop promptly after the test.
5. Apply display filters `dns`, `tcp`, `http` and `tls`; inspect packet details and note packets that are absent or truncated.
6. Save genuine screenshots only. Redact IP addresses, hostnames, usernames and other identifiers before sharing.

## Structured observation log

| Protocol / field | Observation to record | Meaning | Limitation |
|---|---|---|---|
| DNS / `dns.qry.name` | Query name, response visibility, packet numbers | Shows a name-resolution request when the field is present | Encrypted DNS or missing packets may hide it |
| TCP / flags | SYN, SYN-ACK and ACK packets observed | Indicates connection setup activity | A partial capture cannot establish that the connection completed |
| HTTP / method and status | Method, host/path and response status if visible | Describes readable HTTP request/response metadata | Does not prove a full transaction or show all context |
| TLS / handshake | ClientHello/ServerHello fields and packet numbers | Describes TLS connection setup | Does not expose encrypted application content or prove site legitimacy |
| Endpoints / ports | Sanitised source/destination, ports and protocol labels | Provides limited traffic-path metadata | Sanitisation and packet metadata do not identify a user or intent |

Record capture date/time, interface, filter, authorised test action, screenshot filename and redactions. Fill the observation cells from the capture only; do not infer missing results or use synthetic demo rows as evidence.
