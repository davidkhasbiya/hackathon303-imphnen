import pytest

from src.virustotal_client import VirusTotalClient


def test_requires_api_key(monkeypatch):
    monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)

    with pytest.raises(ValueError):
        VirusTotalClient()


def test_rejects_url_input():
    client = VirusTotalClient(api_key="dummy-key")

    with pytest.raises(ValueError):
        client.get_domain_report("https://example.com/path")