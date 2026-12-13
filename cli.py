"""Command line interface for ads.txt Audit."""

import argparse
import csv
import sys

from .audit import add_missing_entry_findings, audit_domain, connect, load_expected, read_domains, report


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="adstxt-audit", description="Fetch publisher ads.txt files and audit their data quality.")
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan", help="Fetch domains from a newline-delimited file")
    scan.add_argument("domains", help="Text file containing one domain per line")
    scan.add_argument("--db", default="adstxt_audit.sqlite3", help="SQLite database path")
    scan.add_argument("--expected", help="Optional CSV: domain,ad_system,seller_account_id")
    scan.add_argument("--timeout", type=float, default=15)
    scan.add_argument("--retries", type=int, default=1)
    scan.add_argument("--delay", type=float, default=0.25, help="Seconds between requests")
    show = sub.add_parser("report", help="Show SQL findings")
    show.add_argument("--db", default="adstxt_audit.sqlite3")
    show.add_argument("--history", action="store_true", help="Include findings from every scan")
    export = sub.add_parser("export", help="Export latest findings as CSV")
    export.add_argument("--db", default="adstxt_audit.sqlite3")
    export.add_argument("--output", default="ads_txt_findings.csv")
    args = parser.parse_args(argv)
    conn = connect(args.db)
    if args.command == "scan":
        if args.expected:
            print(f"Loaded {load_expected(conn, args.expected)} expected entries")
        domains = read_domains(args.domains)
        if not domains:
            print("No domains found in input file.", file=sys.stderr)
            return 2
        for index, domain in enumerate(domains, 1):
            fetch_id = audit_domain(conn, domain, args.timeout, args.retries)
            add_missing_entry_findings(conn, fetch_id)
            latest = conn.execute("SELECT outcome,http_status FROM fetches WHERE id=?", (fetch_id,)).fetchone()
            print(f"[{index}/{len(domains)}] {domain}: {latest['outcome']} (HTTP {latest['http_status'] or 'n/a'})")
            if index < len(domains):
                import time
                time.sleep(max(0, args.delay))
        print(f"\nScan complete. Run: adstxt-audit report --db {args.db}")
        return 0
    rows = report(conn, latest_only=not getattr(args, "history", False))
    if args.command == "report":
        if not rows:
            print("No findings. Latest scans are clean, or no scans have run.")
        for row in rows:
            location = f" line {row['line_number']}" if row["line_number"] else ""
            print(f"{row['domain']}: {row['severity'].upper()} {row['code']}{location} — {row['message']}")
        return 0
    with open(args.output, "w", newline="", encoding="utf-8") as target:
        writer = csv.writer(target)
        writer.writerow(["domain", "fetched_at", "outcome", "http_status", "severity", "code", "line_number", "message"])
        writer.writerows([tuple(row) for row in rows])
    print(f"Exported {len(rows)} findings to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
