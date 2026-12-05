
"""Passive VirusTotal domain reputation client."""

import os
import requests

from .normalizer import normalize_hostname


class VirusTotalClient:
    BASE_URL = "https://www.virustotal.com/api/v3"

    def __init__(self, api_key=None, timeout=20):
        self.api_key = (
            api_key
            or os.getenv("VT_API_KEY")
            or os.getenv("VIRUSTOTAL_API_KEY")
        )
        self.timeout = timeout

        if not self.api_key:
            raise ValueError("VT_API_KEY belum dikonfigurasi")

        self.session = requests.Session()
        self.session.headers.update({
            "Accept": "application/json",
            "x-apikey": self.api_key,
            "User-Agent": "Hackathon303-OSINT-Starter/1.0",
        })

    def get_domain_report(self, domain):
        if not isinstance(domain, str) or not domain.strip():
            raise ValueError("Masukkan hostname yang valid.")

        raw = domain.strip()

        # This command expects a hostname, not a URL.
        if any(char in raw for char in "/?#@") or "://" in raw:
            raise ValueError("Masukkan hostname saja, bukan URL/path.")

        hostname = normalize_hostname(raw)

        if hostname is None:
            raise ValueError("Hostname tidak valid.")

        url = f"{self.BASE_URL}/domains/{hostname}"

        try:
            response = self.session.get(
                url,
                timeout=self.timeout,
            )
        except requests.Timeout as exc:
            raise RuntimeError("VirusTotal request timeout") from exc
        except requests.RequestException as exc:
            raise RuntimeError(
                "Gagal menghubungi VirusTotal"
            ) from exc

        if response.status_code == 401:
            raise RuntimeError("API key VirusTotal tidak valid")
        if response.status_code == 403:
            raise RuntimeError("Akses API VirusTotal ditolak")
        if response.status_code == 404:
            raise RuntimeError(
                "Domain/hostname belum tersedia di VirusTotal"
            )
        if response.status_code == 429:
            raise RuntimeError(
                "Kuota atau rate limit VirusTotal tercapai"
            )
        if response.status_code >= 500:
            raise RuntimeError(
                "VirusTotal sedang mengalami gangguan"
            )

        response.raise_for_status()

        payload = response.json()
        data = payload.get("data", {})
        attributes = data.get("attributes", {})

        return {
            "domain": data.get("id", hostname),
            "reputation": attributes.get("reputation"),
            "last_analysis_stats": attributes.get(
                "last_analysis_stats", {}
            ),
            "categories": attributes.get("categories", {}),
            "last_analysis_date": attributes.get(
                "last_analysis_date"
            ),
            "source": "VirusTotal",
            "source_url": (
                f"https://www.virustotal.com/gui/domain/{hostname}"
            ),
            "status": "UNVERIFIED",
        }
