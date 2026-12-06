
from pathlib import Path

from src.queue_manager import (
    add_observation,
    ingest_netlas_results,
    list_queue,
)
from src.queue_manager import get_candidate_details

def test_fifo_deduplicates_same_hostname_but_keeps_subdomains_separate(
    tmp_path: Path,
):
    database = tmp_path / "test.db"

    hostname, is_new = add_observation(
        database,
        "https://www.example.com/a",
        "source-a",
    )

    assert hostname == "www.example.com"
    assert is_new is True

    hostname, is_new = add_observation(
        database,
        "http://www.example.com/b",
        "source-b",
    )

    assert hostname == "www.example.com"
    assert is_new is False

    hostname, is_new = add_observation(
        database,
        "https://example.com/a",
        "source-c",
    )

    assert hostname == "example.com"
    assert is_new is True

    queue = list_queue(database)

    assert len(queue) == 2
    assert queue[0]["domain"] == "www.example.com"
    assert queue[1]["domain"] == "example.com"


def test_netlas_ingestion_preserves_pages_dev_subdomains(
    tmp_path: Path,
):
    database = tmp_path / "test.db"

    payload = {
        "items": [
            {
                "highlight": {"host": "alpha.pages.dev"},
                "data": {
                    "uri": "https://alpha.pages.dev:443/",
                    "ip": "192.0.2.1",
                },
            },
            {
                "highlight": {"host": "beta.pages.dev"},
                "data": {
                    "uri": "https://beta.pages.dev:443/",
                    "ip": "192.0.2.2",
                },
            },
            {
                "highlight": {"host": "alpha.pages.dev"},
                "data": {
                    "uri": "https://alpha.pages.dev:443/about",
                    "ip": "192.0.2.1",
                },
            },
        ]
    }

    result = ingest_netlas_results(
        database_path=database,
        payload=payload,
        query="test query",
        start=0,
        save=True,
    )

    assert result["domains"] == [
        "alpha.pages.dev",
        "beta.pages.dev",
    ]

    assert result["eligible"] == 2
    assert result["skipped"] == 0
    assert result["saved_new"] == 2
    assert result["saved_existing"] == 1

    queue = list_queue(database)

    assert len(queue) == 2
    assert queue[0]["domain"] == "alpha.pages.dev"
    assert queue[1]["domain"] == "beta.pages.dev"


def test_netlas_ingestion_preserves_http_metadata(tmp_path):
    database = tmp_path / "metadata.db"

    payload = {
        "items": [
            {
                "highlight": {
                    "host": "sample.pages.dev"
                },
                "data": {
                    "host": "sample.pages.dev",
                    "uri": "https://sample.pages.dev:443/",
                    "ip": "192.0.2.10",
                    "http.title": "Sample Indexed Title",
                    "http.status_code": 200,
                },
            }
        ]
    }

    result = ingest_netlas_results(
        database_path=database,
        payload=payload,
        query="http.title:sample",
        save=True,
    )

    assert result["eligible"] == 1
    assert result["saved_new"] == 1

    details = get_candidate_details(
        database,
        "sample.pages.dev",
    )

    assert details is not None

    notes = details["observations"][0]["notes"]

    assert "Sample Indexed Title" in notes
    assert "200" in notes

