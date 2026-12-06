
import json

from src.netra_client import NetraClient


class FakeResponse:
    status_code = 200
    ok = True
    headers = {}

    def raise_for_status(self):
        pass

    def json(self):
        return {
            "model": "deepseek/deepseek-v4.1-flash:uncensored",
            "choices": [
                {
                    "message": {
                        "content": "Analisis awal: belum cukup bukti."
                    },
                    "finish_reason": "stop",
                }
            ],
            "usage": {
                "total_tokens": 100
            },
        }


class FakeSession:
    def __init__(self):
        self.headers = {}
        self.call_args = None

    def post(self, url, **kwargs):
        self.call_args = (url, kwargs)
        return FakeResponse()


def test_netra_analyzes_provider_evidence():
    client = NetraClient(
        api_key="test-key",
        base_url="https://api.netraruntime.com/v1",
        model="deepseek/deepseek-v4.1-flash:uncensored",
    )

    # Gunakan fake session agar tidak memanggil API sungguhan.
    fake_session = FakeSession()
    client.session = fake_session

    result = client.analyze_evidence(
        "sample.pages.dev",
        [
            {
                "source_name": "netlas",
                "source_url": "https://app.netlas.io/",
                "observed_at": "2026-12-06T01:00:00+00:00",
                "notes": "classification: UNVERIFIED",
            },
            {
                "source_name": "virustotal",
                "source_url": "https://www.virustotal.com/",
                "observed_at": "2026-12-06T01:05:00+00:00",
                "notes": '{"malicious": 0}',
            },
            {
                "source_name": "netra_ai",
                "source_url": "https://api.netraruntime.com/",
                "observed_at": "2026-12-06T01:10:00+00:00",
                "notes": "Previous AI response",
            },
        ],
    )

    # Periksa hasil analisis.
    assert result["model"] == (
        "deepseek/deepseek-v4.1-flash:uncensored"
    )
    assert result["evidence_count"] == 2
    assert "belum cukup bukti" in result["content"]
    assert result["finish_reason"] == "stop"

    # Periksa request yang dikirim ke Netra.
    url, kwargs = fake_session.call_args

    assert url.endswith("/chat/completions")

    assert kwargs["json"]["model"] == (
        "deepseek/deepseek-v4.1-flash:uncensored"
    )

    # Pastikan hanya evidence Netlas dan VirusTotal yang dikirim.
    messages = kwargs["json"]["messages"]
    sent_payload = json.loads(messages[1]["content"])

    assert len(sent_payload["evidence"]) == 2
    assert sent_payload["evidence"][0]["source"] == "netlas"
    assert sent_payload["evidence"][1]["source"] == "virustotal"


def test_netra_rejects_invalid_hostname():
    client = NetraClient(
        api_key="test-key",
        base_url="https://api.netraruntime.com/v1",
        model="deepseek/deepseek-v4.1-flash:uncensored",
    )

    try:
        client.analyze_evidence(
            "127.0.0.1",
            [],
        )
    except ValueError:
        pass
    else:
        raise AssertionError(
            "Hostname tidak valid seharusnya ditolak"
        )
