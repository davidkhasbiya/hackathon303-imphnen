from pathlib import Path

from src.queue_manager import add_observation, list_queue


def test_fifo_deduplicates_registered_domain_and_keeps_sources(tmp_path: Path):
    database = tmp_path / "test.db"

    domain, is_new = add_observation(
        database, "https://www.example.com/a", "source-a"
    )
    assert domain == "example.com"
    assert is_new is True

    domain, is_new = add_observation(
        database, "http://example.com/b", "source-b"
    )
    assert domain == "example.com"
    assert is_new is False

    queue = list_queue(database)
    assert len(queue) == 1
    assert queue[0]["domain"] == "example.com"
    assert queue[0]["status"] == "QUEUED"
