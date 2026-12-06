
"""Command-line entry point for the starter project."""
import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

from .config import get_settings
from .netlas_client import NetlasClient, NetlasClientError
from .queue_manager import (
    add_observation,
    list_queue,
    get_candidate_details,
    export_csv,
    export_json,
    ingest_netlas_results,
)
from .virustotal_client import VirusTotalClient
from .netra_client import NetraClient, NetraClientError

def main() -> int:
    parser = argparse.ArgumentParser(
        description="Hackathon 303 OSINT research starter"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser(
        "check-netlas",
        help="Validate Netlas API key (profile endpoint only)",
    )

    add_parser = subparsers.add_parser("add", help="Add candidate to FIFO")
    add_parser.add_argument("url")
    add_parser.add_argument("--source", default="manual")
    add_parser.add_argument("--source-url", default=None)
    add_parser.add_argument("--notes", default="")

    list_parser = subparsers.add_parser("list", help="List FIFO queue")
    list_parser.add_argument("--limit", type=int, default=50)

    show_parser = subparsers.add_parser("show", help="Show candidate evidence")
    show_parser.add_argument("domain")

    analyze_parser = subparsers.add_parser(
        "analyze-domain",
        help="Summarize stored evidence for a domain",
    )
    analyze_parser.add_argument(
        "--domain",
        required=True,
        help="Domain yang ingin dianalisis",
    )

    csv_parser = subparsers.add_parser(
        "export-csv", help="Export evidence to CSV"
    )
    csv_parser.add_argument("--output", default="output/candidates.csv")

    json_parser = subparsers.add_parser(
        "export-json", help="Export evidence to JSON"
    )
    json_parser.add_argument("--output", default="output/claims.json")

    # Netlas search command
    search_parser = subparsers.add_parser(
        "netlas-search",
        help="Search indexed public Netlas data",
    )
    search_parser.add_argument("--query", required=True)
    search_parser.add_argument("--limit", type=int, default=5)
    search_parser.add_argument("--start", type=int, default=0)
    search_parser.add_argument(
        "--save",
        action="store_true",
        help="Save valid domains to local SQLite queue",
    )

    vt_parser = subparsers.add_parser(
        "virustotal-domain",
        help="Lookup passive domain reputation from VirusTotal",
    )

    vt_parser.add_argument(
        "--domain",
        required=True,
        help="Domain yang ingin diperiksa",
    )

    vt_parser.add_argument(
        "--save",
        action="store_true",
        help="Simpan ringkasan laporan ke SQLite",
    )

    ai_parser = subparsers.add_parser(
    "analyze-ai",
    help="Analyze stored evidence using Netra AI",
    )

    ai_parser.add_argument(
        "--domain",
        required=True,
        help="Hostname kandidat yang ingin dianalisis",
    )

    ai_parser.add_argument(
        "--output",
        default=None,
        help="Lokasi file laporan Markdown",
    )

    args = parser.parse_args()
    settings = get_settings()

    # Validate Netlas API key
    if args.command == "check-netlas":
        if not settings.netlas_api_key:
            print("NETLAS_API_KEY belum diisi di file .env")
            return 1

        try:
            NetlasClient(settings.netlas_api_key).validate_api_key()
        except NetlasClientError as exc:
            print(f"Gagal: {exc}")
            return 1

        print("Berhasil: API key Netlas diterima.")
        print("Endpoint profil tidak melakukan pencarian atau scan target.")
        return 0

    # Search Netlas and optionally save results
    if args.command == "netlas-search":
        if not settings.netlas_api_key:
            print("NETLAS_API_KEY belum diisi di .env")
            return 1

        try:
            client = NetlasClient(settings.netlas_api_key)
            payload = client.search_responses(
                args.query,
                limit=args.limit,
                start=args.start,
            )
        except (NetlasClientError, ValueError) as exc:
            print(f"Pencarian gagal: {exc}")
            return 1

        items = payload.get("items", [])
        print(f"Netlas mengembalikan {len(items)} hasil.")

        for index, item in enumerate(items, start=1):
            if not isinstance(item, dict):
                continue

            data = item.get("data", {})
            highlight = item.get("highlight", {})

            if not isinstance(data, dict):
                data = {}
            if not isinstance(highlight, dict):
                highlight = {}

            host = (
                highlight.get("host")
                or data.get("host")
                or data.get("domain")
                or "(host tidak tersedia)"
            )

            uri = data.get("uri", "")
            ip = data.get("ip", "")

            print(f"\n[{index}] Host: {host}")

            if uri:
                print(f"URI: {uri}")

            if ip:
                print(f"IP: {ip}")

        # Process search results for local ingestion
        try:
            summary = ingest_netlas_results(
                settings.database_path,
                payload,
                args.query,
                start=args.start,
                save=args.save,
            )
        except ValueError as exc:
            print(f"Ingestion gagal: {exc}")
            return 1

        print("\nRingkasan ingestion:")
        print(f"Domain valid: {summary['eligible']}")
        print(f"Data dilewati: {summary['skipped']}")

        for domain in summary["domains"]:
            print(f"- {domain}")

        if args.save:
            print(f"\nKandidat baru: {summary['saved_new']}")
            print(
                "Observasi kandidat lama: "
                f"{summary['saved_existing']}"
            )
        else:
            print("\nMode preview: database tidak diubah.")
            print("Gunakan --save hanya setelah hasil diperiksa.")

        print("\nSemua kandidat berstatus belum terverifikasi.")
        return 0

    
    # VirusTotal domain lookup
    if args.command == "virustotal-domain":
        try:
            client = VirusTotalClient(settings.virustotal_api_key)
            report = client.get_domain_report(args.domain)

            stats = report.get("last_analysis_stats") or {}
            last_analysis = report.get("last_analysis_date")

            if isinstance(last_analysis, (int, float)):
                formatted_date = datetime.fromtimestamp(
                    last_analysis,
                    tz=timezone.utc,
                ).strftime("%Y-%m-%d %H:%M:%S UTC")
            else:
                formatted_date = "Tidak tersedia"

            print("\nVirusTotal Domain Report")
            print("=" * 35)
            print(f"Requested hostname: {args.domain}")
            print(f"VT reported domain: {report.get('domain')}")
            print(f"Reputation         : {report.get('reputation')}")
            print(f"Malicious          : {stats.get('malicious', 0)}")
            print(f"Suspicious         : {stats.get('suspicious', 0)}")
            print(f"Harmless           : {stats.get('harmless', 0)}")
            print(f"Undetected         : {stats.get('undetected', 0)}")
            print(f"Last analysis      : {formatted_date}")
            print(f"Source             : {report['source_url']}")
            print("Status             : UNVERIFIED")

            if args.save:
                notes = json.dumps(
                    {
                        "requested_hostname": args.domain,
                        "reported_domain": report.get("domain"),
                        "reputation": report.get("reputation"),
                        "last_analysis_stats": stats,
                        "categories": report.get("categories", {}),
                        "last_analysis_date": last_analysis,
                        "status": "UNVERIFIED",
                    },
                    ensure_ascii=False,
                    sort_keys=True,
                )

                hostname, is_new = add_observation(
                    settings.database_path,
                    args.domain,
                    "virustotal",
                    report["source_url"],
                    notes,
                )

                print("\nEvidence berhasil diproses.")
                print(f"Hostname       : {hostname}")
                print(
                    "Kandidat baru  : Ya"
                    if is_new
                    else "Kandidat baru  : Tidak (sudah ada)"
                )

            else:
                print("\nMode preview: database tidak diubah.")
                print("Gunakan --save untuk menyimpan evidence.")

        except (ValueError, RuntimeError) as exc:
            print(f"VirusTotal error: {exc}")
            return 1

        return 0

    
    # Netra AI evidence analysis
    if args.command == "analyze-ai":
        if not settings.netra_api_key:
            print("NETRA_API_KEY belum dikonfigurasi.")
            return 1

        try:
            result = get_candidate_details(
                settings.database_path,
                args.domain,
            )

            if result is None:
                print("Kandidat tidak ditemukan.")
                return 1

            observations = result["observations"]

            provider_evidence = [
                item for item in observations
                if item["source_name"] in ("netlas", "virustotal")
            ]

            if not provider_evidence:
                print("Belum ada evidence Netlas/VirusTotal.")
                return 1

            client = NetraClient(
                api_key=settings.netra_api_key,
                base_url=settings.netra_base_url,
                model=settings.netra_model,
            )

            report = client.analyze_evidence(
                args.domain,
                provider_evidence,
            )

        except (ValueError, NetraClientError) as exc:
            print(f"AI analysis gagal: {exc}")
            return 1

        generated_at = datetime.now(
            timezone.utc
        ).astimezone().isoformat(timespec="seconds")

        source_names = sorted({
            item["source_name"]
            for item in provider_evidence
        })

        report_document = f"""# AI Investigation Report

        - Hostname: {args.domain}
        - Model: {report['model']}
        - Generated at: {generated_at}
        - Evidence count: {report['evidence_count']}
        - Sources: {', '.join(source_names)}
        - Finish reason: {report['finish_reason']}

        > Laporan ini merupakan analisis bantuan AI,
        > bukan bukti primer atau keputusan hukum.
        > Semua temuan memerlukan pemeriksaan manusia.

        ---

        {report['content']}
        """

        if args.output:
            output_path = Path(args.output)
        else:
            timestamp = datetime.now(
                timezone.utc
            ).strftime("%Y%m%dT%H%M%SZ")

            output_path = (
                Path("output")
                / f"ai-analysis-{args.domain}-{timestamp}.md"
            )

        output_path.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        output_path.write_text(
            report_document,
            encoding="utf-8",
        )

        print("\nAI INVESTIGATION REPORT")
        print("=" * 45)
        print(report["content"])

        print("\nREPORT METADATA")
        print("=" * 45)
        print(f"Model          : {report['model']}")
        print(f"Evidence count : {report['evidence_count']}")
        print(f"Sources        : {', '.join(source_names)}")
        print(f"Token usage    : {report['usage']}")
        print(f"Finish reason  : {report['finish_reason']}")
        if report["finish_reason"] == "length":
            print("WARNING: Laporan AI kemungkinan terpotong.")
        print(f"Saved to       : {output_path}")

        return 0
    
    # Add candidate manually
    if args.command == "add":
        try:
            domain, is_new = add_observation(
                settings.database_path,
                args.url,
                args.source,
                args.source_url,
                args.notes,
            )
        except ValueError as exc:
            print(f"Input ditolak: {exc}")
            return 1

        print(f"Domain: {domain}")
        print(
            "Status: kandidat baru masuk FIFO"
            if is_new
            else "Status: duplikat; observasi sumber dicatat"
        )
        return 0

    # List candidate queue
    if args.command == "list":
        if args.limit < 1:
            print("Limit harus minimal 1.")
            return 1

        rows = list_queue(settings.database_path, args.limit)

        if not rows:
            print("Antrean masih kosong.")
            return 0

        for row in rows:
            print(
                f"#{row['id']} | {row['domain']} | "
                f"{row['status']} | {row['first_seen_at']}"
            )

        return 0

    # Show candidate evidence
    if args.command == "show":
        try:
            result = get_candidate_details(
                settings.database_path, args.domain
            )
        except ValueError as exc:
            print(f"Input ditolak: {exc}")
            return 1

        if result is None:
            print("Kandidat tidak ditemukan.")
            return 1

        candidate = result["candidate"]

        print(
            f"#{candidate['id']} | {candidate['domain']} | "
            f"{candidate['status']} | {candidate['first_seen_at']}"
        )

        for obs in result["observations"]:
            print(f"\nSumber: {obs['source_name']}")
            print(f"URL: {obs['source_url']}")
            print(f"Waktu: {obs['observed_at']}")
            print(f"Catatan: {obs['notes']}")

        return 0

        # Analyze stored domain evidence
    if args.command == "analyze-domain":
        try:
            result = get_candidate_details(
                settings.database_path,
                args.domain,
            )
        except ValueError as exc:
            print(f"Input ditolak: {exc}")
            return 1

        if result is None:
            print("Kandidat tidak ditemukan.")
            return 1

        candidate = result["candidate"]
        observations = result["observations"]

        # Count observations by source
        source_counts = {}

        for obs in observations:
            source = str(obs["source_name"] or "unknown")
            source_counts[source] = source_counts.get(source, 0) + 1

        print("\nDOMAIN EVIDENCE SUMMARY")
        print("=" * 45)
        print(f"Domain              : {candidate['domain']}")
        print(f"Candidate ID        : {candidate['id']}")
        print(f"Queue status        : {candidate['status']}")
        print(f"Total observations  : {len(observations)}")

        print("\nSOURCE SUMMARY")
        print("-" * 45)

        if not source_counts:
            print("Belum ada evidence.")
        else:
            for source, count in sorted(source_counts.items()):
                print(f"{source:<20}: {count}")

        # Display evidence details
        print("\nEVIDENCE DETAILS")
        print("-" * 45)

        for index, obs in enumerate(observations, start=1):
            source = str(obs["source_name"] or "unknown").lower()
            notes = obs["notes"] or ""

            print(f"\n[{index}] Source: {source}")
            print(f"Observed at : {obs['observed_at']}")
            print(f"Source URL  : {obs['source_url']}")

            if source == "virustotal":
                try:
                    vt_data = json.loads(notes)
                except (json.JSONDecodeError, TypeError):
                    vt_data = {}

                if not isinstance(vt_data, dict):
                    vt_data = {}

                stats = vt_data.get("last_analysis_stats") or {}

                if not isinstance(stats, dict):
                    stats = {}

                print("Evidence type: Domain reputation")
                print(f"Reputation  : {vt_data.get('reputation')}")
                print(f"Malicious   : {stats.get('malicious', 0)}")
                print(f"Suspicious  : {stats.get('suspicious', 0)}")
                print(f"Harmless    : {stats.get('harmless', 0)}")
                print(f"Undetected  : {stats.get('undetected', 0)}")

                categories = vt_data.get("categories") or {}
                if isinstance(categories, dict) and categories:
                    print(f"Categories  : {categories}")

                analysis_timestamp = vt_data.get("last_analysis_date")

                if isinstance(analysis_timestamp, (int, float)):
                    try:
                        analysis_date = datetime.fromtimestamp(
                            analysis_timestamp,
                            tz=timezone.utc,
                        )
                        print(
                            "Analysis date: "
                            f"{analysis_date.strftime('%Y-%m-%d %H:%M:%S UTC')}"
                        )
                    except (ValueError, OverflowError, OSError):
                        print("Analysis date: Tidak valid")

            else:
                if notes:
                    print(f"Notes       : {notes}")

        print("\nREVIEW")
        print("-" * 45)
        print("Status       : NEEDS MANUAL REVIEW")
        print("Classification: UNVERIFIED")
        print(
            "Catatan      : Indikator reputasi bukan bukti otomatis "
            "bahwa domain merupakan situs judol."
        )

        return 0

    # Export CSV
    if args.command == "export-csv":
        count = export_csv(
            settings.database_path,
            Path(args.output),
        )

        print(f"CSV diekspor: {args.output} (baris: {count})")
        return 0

    # Export JSON
    if args.command == "export-json":
        count = export_json(
            settings.database_path,
            Path(args.output),
        )

        print(f"JSON diekspor: {args.output} (kandidat: {count})")
        return 0

    return 0

if __name__ == "__main__":
    raise SystemExit(main())
