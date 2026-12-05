"""Minimal Netlas client for safe API-key validation only.

This module does not create scans or query target websites.
"""
from typing import Any

import requests


class NetlasClientError(RuntimeError):
    """Raised for Netlas authentication or service errors."""


class NetlasClient:
    BASE_URL = "https://app.netlas.io/api"

    def __init__(self, api_key: str, timeout: int = 20) -> None:
        if not api_key or not api_key.strip():
            raise ValueError("Netlas API key is empty.")
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers.update(
            {
                "Authorization": f"Bearer {api_key.strip()}",
                "Accept": "application/json",
                "User-Agent": "hackathon303-osint-starter/0.1",
            }
        )

    def validate_api_key(self) -> dict[str, Any]:
        """Call Netlas Get User Profile; docs say this does not use search quota."""
        url = f"{self.BASE_URL}/users/current/"
        try:
            response = self.session.get(url, timeout=self.timeout)
        except requests.Timeout as exc:
            raise NetlasClientError("Netlas request timed out.") from exc
        except requests.RequestException as exc:
            raise NetlasClientError("Could not connect to Netlas.") from exc

        if response.status_code == 401:
            raise NetlasClientError("HTTP 401: API key is invalid or not accepted.")
        if response.status_code == 403:
            raise NetlasClientError("HTTP 403: account/key lacks permission for this endpoint.")
        if response.status_code == 429:
            raise NetlasClientError("HTTP 429: Netlas rate limit reached; wait before retrying.")
        if response.status_code >= 500:
            raise NetlasClientError(f"Netlas server error: HTTP {response.status_code}.")
        if not response.ok:
            raise NetlasClientError(f"Netlas returned HTTP {response.status_code}.")

        try:
            payload = response.json()
        except ValueError as exc:
            raise NetlasClientError("Netlas returned a non-JSON response.") from exc

        if not isinstance(payload, dict):
            raise NetlasClientError("Unexpected Netlas profile response format.")
        return payload

    
    def search_responses(
        self,
        query: str,
        limit: int = 5,
        start: int = 0,
    ) -> dict[str, Any]:
        """Search public Netlas response indices; does not scan targets."""
        if not query or not query.strip():
            raise ValueError("Search query cannot be empty.")

        if not 1 <= limit <= 20:
            raise ValueError("Limit must be between 1 and 20.")

        if not 0 <= start <= 9980:
            raise ValueError("Start must be between 0 and 9980.")

        url = f"{self.BASE_URL}/responses/"

        try:
            response = self.session.get(
                url,
                params={
                    "q": query.strip(),
                    "start": start,
                    "fields": "host,domain,ip,uri",
                },
                timeout=self.timeout,
            )
        except requests.Timeout as exc:
            raise NetlasClientError("Netlas search timed out.") from exc
        except requests.RequestException as exc:
            raise NetlasClientError("Could not connect to Netlas search.") from exc

        if response.status_code == 401:
            raise NetlasClientError("HTTP 401: API key invalid.")
        if response.status_code == 402:
            raise NetlasClientError("HTTP 402: Search quota/coins exhausted.")
        if response.status_code == 403:
            raise NetlasClientError("HTTP 403: Search access denied.")
        if response.status_code == 429:
            retry_after = response.headers.get("Retry-After", "unknown")
            raise NetlasClientError(
                f"HTTP 429: Rate limited. Retry-After: {retry_after}"
            )
        if response.status_code >= 500:
            raise NetlasClientError(
                f"Netlas server error: HTTP {response.status_code}."
            )
        if not response.ok:
            raise NetlasClientError(
                f"Netlas returned HTTP {response.status_code}."
            )

        try:
            payload = response.json()
        except ValueError as exc:
            raise NetlasClientError(
                "Netlas returned non-JSON search results."
            ) from exc

        if not isinstance(payload, dict):
            raise NetlasClientError("Unexpected Netlas search response.")

        items = payload.get("items")
        if not isinstance(items, list):
            raise NetlasClientError(
                "Netlas response does not contain an items list."
            )

        payload["items"] = items[:limit]
        return payload

