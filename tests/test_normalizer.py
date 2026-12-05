from src.normalizer import normalize_domain


def test_normalizes_url_to_registered_domain():
    assert normalize_domain("https://www.example.com/login") == "example.com"
    assert normalize_domain("http://sub.example.co.id/path") == "example.co.id"


def test_rejects_ip_and_localhost():
    assert normalize_domain("http://127.0.0.1") is None
    assert normalize_domain("localhost:8000") is None


def test_rejects_empty_or_invalid_input():
    assert normalize_domain("") is None
    assert normalize_domain("https://") is None

def test_rejects_credentials():
    assert normalize_domain("https://user:pass@example.com") is None


def test_rejects_ports():
    assert normalize_domain("https://example.com:443") is None
    assert normalize_domain("example.com:8080") is None


def test_rejects_non_http_schemes():
    assert normalize_domain("ftp://example.com") is None


def test_rejects_malformed_hostnames():
    assert normalize_domain("https://exa mple.com") is None
    assert normalize_domain("https://example..com") is None
    assert normalize_domain("https://-example.com") is None


def test_rejects_ipv6():
    assert normalize_domain("http://[::1]") is None


def test_normalizes_case_and_trailing_dot():
    assert normalize_domain("HTTPS://WWW.Example.COM.") == "example.com"
