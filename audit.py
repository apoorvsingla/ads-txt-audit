"""Fetch ads.txt files and persist parsed records and findings in SQLite."""

from __future__ import annotations

import sqlite3
import time
from collections import Counter
from datetime import datetime, timezone
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

USER_AGENT = "ads-txt-audit/1.0 (+https://github.com/)"


def normalize_domain(value: str) -> str:
    """Normalize a domain or URL to a lowercase hostname."""
    value = value.strip()
    if not value or value.startswith("#"):
        return ""
    if "://" in value:
        from urllib.parse import urlsplit
        value = urlsplit(value).hostname or ""
    value = value.split("/", 1)[0].split(":", 1)[0].strip().rstrip(".").lower()
    if value.startswith("www."):
        value = value[4:]
    return value


def connect(database: str) -> sqlite3.Connection:
    conn = sqlite3.connect(database)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS fetches (
            id INTEGER PRIMARY KEY,
            domain TEXT NOT NULL,
            fetched_at TEXT NOT NULL,
            url TEXT NOT NULL,
            http_status INTEGER,
            outcome TEXT NOT NULL,
            error TEXT,
            content_type TEXT,
            byte_count INTEGER NOT NULL DEFAULT 0
        );
        CREATE INDEX IF NOT EXISTS idx_fetches_domain_time ON fetches(domain, fetched_at);
        CREATE TABLE IF NOT EXISTS entries (
            id INTEGER PRIMARY KEY,
            fetch_id INTEGER NOT NULL REFERENCES fetches(id) ON DELETE CASCADE,
            line_number INTEGER NOT NULL,
            raw_line TEXT NOT NULL,
            ad_system TEXT,
            seller_account_id TEXT,
            relationship TEXT,
            certification_authority_id TEXT,
            entry_type TEXT NOT NULL,
            UNIQUE(fetch_id, line_number)
        );
        CREATE INDEX IF NOT EXISTS idx_entries_fetch ON entries(fetch_id);
        CREATE TABLE IF NOT EXISTS expected_entries (
            domain TEXT NOT NULL,
            ad_system TEXT NOT NULL,
            seller_account_id TEXT NOT NULL,
            PRIMARY KEY(domain, ad_system, seller_account_id)
        );
        CREATE TABLE IF NOT EXISTS findings (
            id INTEGER PRIMARY KEY,
            fetch_id INTEGER NOT NULL REFERENCES fetches(id) ON DELETE CASCADE,
            severity TEXT NOT NULL,
            code TEXT NOT NULL,
            line_number INTEGER,
            message TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_findings_fetch ON findings(fetch_id);
    """)
    return conn


def read_domains(path: str) -> list[str]:
    with open(path, encoding="utf-8") as source:
        return list(dict.fromkeys(d for d in (normalize_domain(line) for line in source) if d))


def load_expected(conn: sqlite3.Connection, path: str) -> int:
    """Load CSV rows: domain,ad_system,seller_account_id."""
    import csv
    count = 0
    with open(path, newline="", encoding="utf-8-sig") as source:
        for row in csv.reader(source):
            if not row or row[0].strip().startswith("#"):
                continue
            if len(row) < 3:
                continue
            domain = normalize_domain(row[0])
            system, seller = row[1].strip().lower(), row[2].strip()
            if domain and system and seller and not (domain == "domain" and system == "ad_system"):
                conn.execute("INSERT OR IGNORE INTO expected_entries VALUES (?, ?, ?)", (domain, system, seller))
                count += 1
    conn.commit()
    return count


def parse_lines(body: str) -> list[dict]:
    records = []
    for number, source_line in enumerate(body.splitlines(), 1):
        raw = source_line.strip()
        if not raw or raw.startswith("#"):
            continue
        # Comments may follow a record, separated by a comma.
        line = raw.split("#", 1)[0].strip()
        fields = [part.strip() for part in line.split(",")]
        if len(fields) == 1 and fields[0].upper() == "ADS.TXT":
            records.append(dict(line_number=number, raw_line=raw, ad_system="", seller_account_id="", relationship="", certification_authority_id="", entry_type="directive"))
        elif len(fields) >= 3 and fields[0] and fields[1] and fields[2].upper() in {"DIRECT", "RESELLER"}:
            records.append(dict(line_number=number, raw_line=raw, ad_system=fields[0].lower(), seller_account_id=fields[1], relationship=fields[2].upper(), certification_authority_id=fields[3] if len(fields) > 3 else "", entry_type="seller"))
        else:
            records.append(dict(line_number=number, raw_line=raw, ad_system="", seller_account_id="", relationship="", certification_authority_id="", entry_type="invalid"))
    return records


def fetch_one(domain: str, timeout: float = 15, retries: int = 1) -> dict:
    url = f"https://{domain}/ads.txt"
    last_error = "request failed"
    for attempt in range(retries + 1):
        try:
            request = Request(url, headers={"User-Agent": USER_AGENT, "Accept": "text/plain,*/*;q=0.8"})
            with urlopen(request, timeout=timeout) as response:
                raw = response.read(2_000_001)
                if len(raw) > 2_000_000:
                    return dict(url=url, status=response.status, outcome="too_large", error="Response exceeded 2 MB", content_type=response.headers.get("Content-Type"), body="")
                body = raw.decode("utf-8-sig", errors="replace")
                return dict(url=response.geturl(), status=response.status, outcome="ok", error=None, content_type=response.headers.get("Content-Type"), body=body)
        except HTTPError as exc:
            outcome = "not_found" if exc.code == 404 else "http_error"
            return dict(url=url, status=exc.code, outcome=outcome, error=str(exc), content_type=None, body="")
        except (URLError, TimeoutError, OSError) as exc:
            last_error = str(exc)
            if attempt < retries:
                time.sleep(0.5 * (attempt + 1))
    return dict(url=url, status=None, outcome="network_error", error=last_error, content_type=None, body="")


def audit_domain(conn: sqlite3.Connection, domain: str, timeout: float = 15, retries: int = 1) -> int:
    result = fetch_one(domain, timeout, retries)
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    cur = conn.execute("INSERT INTO fetches(domain,fetched_at,url,http_status,outcome,error,content_type,byte_count) VALUES(?,?,?,?,?,?,?,?)",
                       (domain, now, result["url"], result["status"], result["outcome"], result["error"], result["content_type"], len(result["body"].encode("utf-8"))))
    fetch_id = cur.lastrowid
    findings = []
    if result["outcome"] != "ok":
        severity = "error" if result["outcome"] in {"network_error", "http_error", "too_large"} else "warning"
        findings.append((severity, result["outcome"], None, result["error"] or f"Fetch outcome: {result['outcome']}"))
    records = parse_lines(result["body"]) if result["outcome"] == "ok" else []
    for rec in records:
        conn.execute("""INSERT INTO entries(fetch_id,line_number,raw_line,ad_system,seller_account_id,relationship,certification_authority_id,entry_type)
                     VALUES(:fetch_id,:line_number,:raw_line,:ad_system,:seller_account_id,:relationship,:certification_authority_id,:entry_type)""", {**rec, "fetch_id": fetch_id})
        if rec["entry_type"] == "invalid":
            findings.append(("error", "malformed_line", rec["line_number"], "Expected ad_system, seller_account_id, DIRECT|RESELLER"))
    counts = Counter((r["ad_system"], r["seller_account_id"]) for r in records if r["entry_type"] == "seller")
    for (system, seller), count in counts.items():
        if count > 1:
            findings.append(("warning", "duplicate_entry", None, f"{system}, {seller} appears {count} times"))
    if result["outcome"] == "ok" and not records:
        findings.append(("warning", "empty_file", None, "File contains no non-comment records"))
    for severity, code, line, message in findings:
        conn.execute("INSERT INTO findings(fetch_id,severity,code,line_number,message) VALUES(?,?,?,?,?)", (fetch_id, severity, code, line, message))
    conn.commit()
    return fetch_id


def add_missing_entry_findings(conn: sqlite3.Connection, fetch_id: int) -> int:
    cur = conn.execute("""INSERT INTO findings(fetch_id,severity,code,message)
        SELECT ?, 'warning', 'missing_expected_entry', 'Missing expected entry: ' || x.ad_system || ', ' || x.seller_account_id
        FROM expected_entries x JOIN fetches f ON f.id = ? AND f.domain = x.domain
        WHERE NOT EXISTS (SELECT 1 FROM entries e WHERE e.fetch_id = f.id AND e.entry_type='seller' AND e.ad_system=x.ad_system AND e.seller_account_id=x.seller_account_id)""", (fetch_id, fetch_id))
    conn.commit()
    return cur.rowcount


def report(conn: sqlite3.Connection, latest_only: bool = True) -> list[sqlite3.Row]:
    scope = "AND f.id = (SELECT MAX(f2.id) FROM fetches f2 WHERE f2.domain=f.domain)" if latest_only else ""
    return conn.execute(f"""SELECT f.domain,f.fetched_at,f.outcome,f.http_status,fd.severity,fd.code,fd.line_number,fd.message
        FROM findings fd JOIN fetches f ON f.id=fd.fetch_id WHERE 1=1 {scope}
        ORDER BY f.domain,fd.severity DESC,fd.code,fd.line_number""").fetchall()
