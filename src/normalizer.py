
"""Normalize and validate public HTTP(S) hostnames and domains."""

from urllib.parse import urlsplit
import ipaddress
import re

import tldextract

_EXTRACT = tldextract.TLDExtract(suffix_list_urls=None)

_INVALID_HOST_CHARS = re.compile(r"[^a-z0-9.-]")


def normalize_hostname(value: str) -> str | None:
    """
    Return the complete hostname.

    Examples:
        https://www.example.com/login -> www.example.com
        spbu777-slot-gacor.pages.dev -> spbu777-slot-gacor.pages.dev

    Reject malformed URLs, IP literals, and local hostnames.
    """
    if not isinstance(value, str):
        return None

    raw = value.strip()

    if not raw or any(char.isspace() for char in raw):
        return None

    if "://" in raw:
        try:
            parsed = urlsplit(raw)
        except ValueError:
            return None

        if parsed.scheme.lower() not in {"http", "https"}:
            return None

        if parsed.username is not None or parsed.password is not None:
            return None

        try:
            if parsed.port is not None:
                return None
        except ValueError:
            return None

        host = parsed.hostname
    else:
        if any(char in raw for char in "/?#@"):
            return None

        if ":" in raw:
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
        ipaddress.ip_address(host)
        return None
    except ValueError:
        pass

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

    return host


def normalize_domain(value: str) -> str | None:
    """
    Return the registrable domain.

    Example:
        spbu777-slot-gacor.pages.dev -> pages.dev
    """
    hostname = normalize_hostname(value)

    if hostname is None:
        return None

    extracted = _EXTRACT(hostname)

    if not extracted.domain or not extracted.suffix:
        return None

    return f"{extracted.domain}.{extracted.suffix}".lower()
