"""Normalize and validate public URLs/hostnames into registrable domains."""

from urllib.parse import urlsplit
import ipaddress
import re

import tldextract

_EXTRACT = tldextract.TLDExtract(suffix_list_urls=None)

_INVALID_HOST_CHARS = re.compile(r"[^a-z0-9.-]")


def normalize_domain(value: str) -> str | None:
    """Return registrable domain; reject malformed, private, or local inputs."""
    if not isinstance(value, str):
        return None

    raw = value.strip()
    if not raw or any(char.isspace() for char in raw):
        return None

    # Accept either a bare hostname or an explicit HTTP(S) URL.
    if "://" in raw:
        try:
            parsed = urlsplit(raw)
        except ValueError:
            return None

        if parsed.scheme.lower() not in {"http", "https"}:
            return None

        # Reject credentials, ports, query/fragment-only URLs without a host.
        if parsed.username is not None or parsed.password is not None:
            return None

        try:
            if parsed.port is not None:
                return None
        except ValueError:
            return None

        host = parsed.hostname
    else:
        # Bare hostname must not contain URL path/query/fragment or credentials.
        if any(char in raw for char in "/?#@"):
            return None

        # Reject explicit ports, including localhost:8000.
        if raw.count(":") > 0:
            return None

        host = raw

    if not host:
        return None

    host = host.rstrip(".").lower()

    if not host or len(host) > 253:
        return None

    if host in {"localhost", "localhost.localdomain"}:
        return None

    if _INVALID_HOST_CHARS.search(host):
        return None

    if ".." in host or host.startswith(".") or host.endswith("."):
        return None

    try:
        ip = ipaddress.ip_address(host)
        # Reject all IP literals, including IPv6.
        return None
    except ValueError:
        pass

    # Require syntactically valid DNS labels.
    labels = host.split(".")
    if any(
        not label
        or len(label) > 63
        or label.startswith("-")
        or label.endswith("-")
        for label in labels
    ):
        return None

    extracted = _EXTRACT(host)

    if not extracted.domain or not extracted.suffix:
        return None

    return f"{extracted.domain}.{extracted.suffix}".lower()