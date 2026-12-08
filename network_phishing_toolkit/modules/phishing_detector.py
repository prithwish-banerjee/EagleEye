import json
import re
import ipaddress
from urllib.parse import urlsplit
from email.utils import parseaddr

from config import DATA_DIR
from modules.risk_engine import risk_class


URL_PATTERN = re.compile(r"https?://[^\s<>\])]+|www\.[^\s<>\])]+", re.I)
URGENT_WORDS = ("urgent", "immediately", "suspend", "expire", "verification",
                "verify", "action required", "within 24 hours")
URL_HOST_TERMS = ("login", "verify", "secure", "update", "account")


def _url_details(url):
    cleaned = url.rstrip(".,;:!?")
    candidate = cleaned if cleaned.lower().startswith(("http://", "https://")) else "http://" + cleaned
    try:
        parsed = urlsplit(candidate)
        host = (parsed.hostname or "").rstrip(".").lower()
        parsed.port
    except ValueError:
        return cleaned, "", "", False
    if not host:
        return cleaned, "", parsed.scheme.lower(), False
    try:
        ascii_host = host.encode("idna").decode("ascii")
    except UnicodeError:
        ascii_host = host
    return cleaned, ascii_host, parsed.scheme.lower(), bool(parsed.username or parsed.password)


def _sender_domains(text):
    match = re.search(r"(?:From|Sender):\s*([^\n]+)", text, re.I)
    sender_text = match.group(1).strip() if match else text.splitlines()[0].strip() if text.splitlines() else ""
    _, address = parseaddr(sender_text)
    if "@" not in address:
        return []
    domain = address.rsplit("@", 1)[1].strip().rstrip(".").lower()
    if not domain or any(character.isspace() for character in domain):
        return []
    try:
        return [domain.encode("idna").decode("ascii")]
    except UnicodeError:
        return [domain]


def _domains_related(first, second):
    return (
        first == second
        or first.endswith("." + second)
        or second.endswith("." + first)
    )


def _has_url_host_term(host):
    labels = re.split(r"[^a-z0-9]+", host)
    return any(term in labels for term in URL_HOST_TERMS)


def load_mock_messages():
    with open(DATA_DIR / "mock_messages.json", "r", encoding="utf-8") as handle:
        return json.load(handle)


def analyse_message(message):
    text = message.strip()
    lowered = text.lower()
    findings = []
    score = 0

    def add(weight, title, explanation):
        nonlocal score
        score += weight
        findings.append({"warning": title, "explanation": explanation})

    urls = [match.rstrip(".,;:!?") for match in URL_PATTERN.findall(text)]
    url_details = [_url_details(url) for url in urls]
    sender_domains = _sender_domains(text)
    if url_details:
        if any(scheme == "http" for _, _, scheme, _ in url_details):
            add(10, "Unencrypted HTTP link",
                "The link uses HTTP, which does not protect the connection. This alone does not establish that the destination is malicious.")
        if any(host and _has_url_host_term(host) for _, host, _, _ in url_details):
            add(12, "Security-themed URL label",
                "The hostname uses a login, verification, security, update or account label. Check the actual domain independently.")
        if any(host and any(label.startswith("xn--") for label in host.split("."))
               for _, host, _, _ in url_details):
            add(14, "Internationalised URL hostname",
                "The hostname contains an IDN/punycode label; visually similar characters can be confusing, so verify it independently.")
        if any(has_userinfo for _, _, _, has_userinfo in url_details):
            add(18, "URL contains embedded user information",
                "Text before the @ sign can disguise the destination hostname; inspect the parsed hostname rather than the displayed label.")
        ip_hosts = []
        for _, host, _, _ in url_details:
            try:
                ipaddress.ip_address(host)
                ip_hosts.append(host)
            except ValueError:
                pass
        if ip_hosts:
            add(18, "URL uses an IP-address host",
                "The destination is written as an IP address instead of a domain name. Verify the destination through a trusted channel.")

        if sender_domains and any(
            host and not _domains_related(sender_domains[0], host)
            for _, host, _, _ in url_details
        ):
            add(16, "Sender and link domains differ",
                "The message's sender domain and link hostname are different. This can be legitimate, but the relationship is not verified here.")

    matches = [word for word in URGENT_WORDS if word in lowered]
    if matches:
        add(min(24, 8 + 4 * len(matches)), "Urgent or threatening language",
            "Pressure to act quickly can reduce careful checking: " + ", ".join(matches[:5]) + ".")

    secret_terms = ("password", "otp", "one-time password", "verification code", "mfa code")
    if any(term in lowered for term in secret_terms):
        add(26, "Password or OTP request",
            "Legitimate organisations normally do not ask users to disclose passwords or authentication codes.")

    confidential_terms = ("confidential", "identity document", "bank account", "personal data")
    if any(term in lowered for term in confidential_terms):
        add(10, "Confidential information request",
            "Unexpected requests for private or financial information are an impersonation warning sign.")

    attachment_match = re.search(r"attachment|attached|invoice|document|pdf|zip", lowered)
    if attachment_match:
        add(12, "Unexpected attachment reference",
            "Attachments can conceal malware or lead to fraudulent sign-in pages.")

    bad_grammar = len(re.findall(r"\b(kindly|dear customer|respected|deactivate|unauthorised)\b", lowered))
    if bad_grammar:
        add(6, "Unusual or generic phrasing",
            "Generic greetings and unusual wording can indicate a templated scam.")

    score = min(100, score)
    return {
        "score": score,
        "classification": risk_class(score),
        "findings": findings,
        "urls": urls,
        "sender_domains": sender_domains,
        "url_domains": [host for _, host, _, _ in url_details if host],
        "disclaimer": "This transparent rule-based score indicates suspicious indicators, not definitive proof.",
    }
