
from src.normalizer import normalize_domain, normalize_hostname


# Tests for registrable domain normalization
def test_normalizes_url_to_registered_domain():
    assert normalize_domain("https://www.example.com/login") == "example.com"
    assert normalize_domain("http://sub.example.co.id/path") == "example.co.id"


def test_normalizes_domain_case_and_trailing_dot():
    assert normalize_domain("HTTPS://WWW.Example.COM.") == "example.com"


# Tests for hostname normalization
def test_normalize_hostname_preserves_subdomains():
    assert (
        normalize_hostname("https://www.example.com/login")
        == "www.example.com"
    )

    assert (
        normalize_hostname("http://sub.example.co.id/path")
        == "sub.example.co.id"
    )

    assert (
        normalize_hostname("spbu777-slot-gacor.pages.dev")
        == "spbu777-slot-gacor.pages.dev"
    )

    assert (
        normalize_hostname("servergacoramp.pages.dev")
        == "servergacoramp.pages.dev"
    )


def test_normalize_hostname_case_and_trailing_dot():
    assert (
        normalize_hostname("HTTPS://WWW.Example.COM.")
        == "www.example.com"
    )


# Tests for invalid hostname inputs
def test_rejects_ip_and_localhost():
    assert normalize_hostname("http://127.0.0.1") is None
    assert normalize_hostname("localhost:8000") is None


def test_rejects_empty_or_invalid_input():
    assert normalize_hostname("") is None
    assert normalize_hostname("https://") is None


def test_rejects_credentials():
    assert normalize_hostname("https://user:pass@example.com") is None


def test_rejects_ports():
    assert normalize_hostname("https://example.com:443") is None
    assert normalize_hostname("example.com:8080") is None


def test_rejects_non_http_schemes():
    assert normalize_hostname("ftp://example.com") is None


def test_rejects_malformed_hostnames():
    assert normalize_hostname("https://exa mple.com") is None
    assert normalize_hostname("https://example..com") is None
    assert normalize_hostname("https://-example.com") is None


def test_rejects_ipv6():
    assert normalize_hostname("http://[::1]") is None
