"""FIFO candidate queue with deduplication by hostname."""
import csv
import json

from urllib.parse import urlencode
from datetime import datetime, timezone
from pathlib import Path

from .normalizer import normalize_hostname
from .storage import connect


def add_observation(
    database_path: Path,
    raw_url: str,
    source_name: str,
    source_url: str | None = None,
    notes: str = "",
) -> tuple[str, bool]:
    domain = normalize_hostname(raw_url)
    if domain is None:
        raise ValueError("Input is not a valid public domain/URL.")

    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    observation_url = (source_url or raw_url).strip()

    with connect(database_path) as db:
        row = db.execute(
            "SELECT id FROM candidates WHERE domain = ?", (domain,)
        ).fetchone()

        is_new = row is None
        if is_new:
            cursor = db.execute(
                "INSERT INTO candidates(domain, first_seen_at, status) VALUES (?, ?, 'QUEUED')",
                (domain, now),
            )
            candidate_id = cursor.lastrowid
        else:
            candidate_id = row["id"]

        db.execute(
            """INSERT INTO observations
                (candidate_id, source_name, source_url, observed_at, notes)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(candidate_id, source_name, source_url)
                DO UPDATE SET
                    observed_at = excluded.observed_at,
                    notes = excluded.notes""",
            (candidate_id, source_name, observation_url, now, notes),
        )

    return domain, is_new


def list_queue(database_path: Path, limit: int = 50) -> list[dict]:
    with connect(database_path) as db:
        rows = db.execute(
            """SELECT id, domain, first_seen_at, status
               FROM candidates
               WHERE status IN ('NEW', 'QUEUED', 'PROCESSING', 'VERIFIED', 'REJECTED')
               ORDER BY id ASC LIMIT ?""",
            (limit,),
        ).fetchall()
        return [dict(row) for row in rows]


def get_candidate_details(database_path: Path, raw_domain: str):
    domain = normalize_hostname(raw_domain)
    if domain is None:
        raise ValueError("Domain tidak valid.")

    with connect(database_path) as db:
        candidate = db.execute(
            "SELECT id, domain, first_seen_at, status FROM candidates WHERE domain = ?",
            (domain,),
        ).fetchone()

        if candidate is None:
            return None

        observations = db.execute(
            """SELECT source_name, source_url, observed_at, notes
               FROM observations
               WHERE candidate_id = ?
               ORDER BY observed_at ASC""",
            (candidate["id"],),
        ).fetchall()

    return {
        "candidate": dict(candidate),
        "observations": [dict(row) for row in observations],
    }


def get_export_rows(database_path: Path):
    with connect(database_path) as db:
        rows = db.execute(
            """SELECT c.id AS candidate_id, c.domain, c.first_seen_at, c.status,
                      o.source_name, o.source_url, o.observed_at, o.notes
               FROM candidates c
               LEFT JOIN observations o ON o.candidate_id = c.id
               ORDER BY c.id ASC, o.observed_at ASC"""
        ).fetchall()

    return [dict(row) for row in rows]


def export_csv(database_path: Path, output_path: Path):
    rows = get_export_rows(database_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    fields = [
        "candidate_id", "domain", "first_seen_at", "status",
        "source_name", "source_url", "observed_at", "notes",
    ]

    with output_path.open("w", encoding="utf-8-sig", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)

    return len(rows)


def export_json(database_path: Path, output_path: Path):
    rows = get_export_rows(database_path)
    candidates = {}

    for row in rows:
        candidate_id = row["candidate_id"]

        if candidate_id not in candidates:
            candidates[candidate_id] = {
                "id": candidate_id,
                "domain": row["domain"],
                "first_seen_at": row["first_seen_at"],
                "status": row["status"],
                "observations": [],
            }

        if row["source_name"] is not None:
            candidates[candidate_id]["observations"].append({
                "source_name": row["source_name"],
                "source_url": row["source_url"],
                "observed_at": row["observed_at"],
                "notes": row["notes"],
            })

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        json.dumps(
            {"schema_version": 1, "candidates": list(candidates.values())},
            indent=2,
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )

    return len(candidates)


def ingest_netlas_results(
    database_path: Path,
    payload: dict,
    query: str,
    start: int = 0,
    save: bool = False,
) -> dict:
    """Extract valid domains from Netlas results and optionally save them."""

    items = payload.get("items", [])
    if not isinstance(items, list):
        raise ValueError("Netlas items must be a list.")

    domains = []
    seen_domains = set()
    skipped = 0
    saved_new = 0
    saved_existing = 0

    for offset, item in enumerate(items, start=1):
        if not isinstance(item, dict):
            skipped += 1
            continue

        data = item.get("data", {})
        highlight = item.get("highlight", {})

        if not isinstance(data, dict):
            data = {}
        if not isinstance(highlight, dict):
            highlight = {}

        host_values = [
            highlight.get("host"),
            data.get("host"),
            data.get("domain"),
        ]

        raw_host = next(
            (
                value.strip()
                for value in host_values
                if isinstance(value, str) and value.strip()
            ),
            None,
        )

        domain = normalize_hostname(raw_host) if raw_host else None

        if domain is None:
            skipped += 1
            continue

        result_number = start + offset
        uri = str(data.get("uri") or "")
        ip = str(data.get("ip") or "")

        http_data = data.get("http", {})

        if not isinstance(http_data, dict):
            http_data = {}

        title_candidates = [
            data.get("http.title"),
            http_data.get("title"),
            highlight.get("http.title"),
            highlight.get("title"),
        ]

        indexed_title = next(
            (
                value.strip()
                for value in title_candidates
                if isinstance(value, str) and value.strip()
            ),
            None,
        )

        status_candidates = [
            data.get("http.status_code"),
            http_data.get("status_code"),
            highlight.get("http.status_code"),
        ]

        http_status = next(
            (
                value
                for value in status_candidates
                if isinstance(value, (int, str))
                and str(value).strip()
            ),
            None,
        )

        source_url = (
            "https://app.netlas.io/api/responses/?"
            + urlencode({"q": query, "start": start})
            + f"#result-{result_number}"
        )

        notes = (
            f"Netlas query: {query}; "
            f"result: {result_number}; "
            f"indexed URI: {uri}; "
            f"indexed IP: {ip}; "
            f"indexed title: {indexed_title or 'not available'}; "
            f"indexed HTTP status: {http_status or 'not available'}; "
            "classification: UNVERIFIED"
        )

        if domain not in seen_domains:
            domains.append(domain)
            seen_domains.add(domain)

        if save:
            _, is_new = add_observation(
                database_path,
                domain,
                "netlas",
                source_url,
                notes,
            )

            if is_new:
                saved_new += 1
            else:
                saved_existing += 1

    return {
        "domains": domains,
        "eligible": len(domains),
        "skipped": skipped,
        "saved_new": saved_new,
        "saved_existing": saved_existing,
    }


