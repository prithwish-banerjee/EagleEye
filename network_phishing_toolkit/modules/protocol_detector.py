def protocol_label(row):
    """Return a readable protocol label from packet fields."""
    protocol = str(row.get("protocol", "")).strip().lower()
    stack = str(row.get("protocol_stack", "")).strip().lower()
    layers = f"{protocol} {stack}"

    def present(field):
        value = row.get(field, "")
        return value is not None and str(value).strip().lower() not in (
            "", "nan", "none", "<na>",
        )

    if "tls" in layers or "ssl" in layers or "https" in layers or present("tls_handshake"):
        return "HTTPS/TLS"
    if "http" in layers or present("http_method") or present("http_status"):
        return "HTTP"
    if "dns" in layers or present("dns_query"):
        return "DNS"
    if "tcp" in layers or present("source_port") or present("destination_port"):
        return "TCP"
    if "udp" in layers or present("udp_source_port") or present("udp_destination_port"):
        return "UDP"
    if "icmp" in layers:
        return "ICMP"
    return "Other"
