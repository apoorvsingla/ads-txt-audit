# ads.txt Audit

A free command-line tool that fetches publisher `ads.txt` files, stores every scan in SQLite, and reports common data-quality problems with SQL. It uses only the Python standard library at runtime.

## What it checks

- Missing files (HTTP 404), other HTTP errors, timeouts, and network failures
- Malformed non-comment records
- Duplicate seller entries (same ad system and seller account ID)
- Expected seller entries missing from a publisher's file
- Empty files and oversized responses

Scans are retained as history. The default report shows findings from each domain's latest scan; use `--history` to inspect older scans.

## Quick start

Requires Python 3.10 or newer.

```bash
git clone https://github.com/YOUR_USERNAME/ads-txt-audit.git
cd ads-txt-audit
python -m venv .venv
```

Activate the environment (`.venv\\Scripts\\Activate.ps1` on Windows, or `source .venv/bin/activate` on macOS/Linux), then install:

```bash
python -m pip install -e .
```

Create `domains.txt` with one hostname per line, then scan and report:

```bash
adstxt-audit scan domains.txt --db audit.sqlite3
adstxt-audit report --db audit.sqlite3
adstxt-audit export --db audit.sqlite3 --output findings.csv
```

You can also run without installing via `python -m adstxt_audit.cli` from the project directory.

## Expected entries

To check that known sellers are present, pass a CSV with columns `domain,ad_system,seller_account_id`:

```csv
domain,ad_system,seller_account_id
publisher.example,google.com,pub-1234567890123456
publisher.example,indexexchange.com,12345
```

Then run `adstxt-audit scan domains.txt --expected expected_entries.csv`. A missing expected seller is reported for each scanned domain that has expectations. Use hostnames or URLs in the `domain` column; hostnames are normalized to lowercase without `www.`.

## SQL examples

Open the database with `sqlite3 audit.sqlite3` or any SQLite viewer.

```sql
-- Duplicate seller entries in the most recent fetch for each domain
WITH latest AS (
  SELECT domain, MAX(id) AS fetch_id FROM fetches GROUP BY domain
)
SELECT f.domain, e.ad_system, e.seller_account_id, COUNT(*) AS copies
FROM latest l
JOIN fetches f ON f.id = l.fetch_id
JOIN entries e ON e.fetch_id = f.id AND e.entry_type = 'seller'
GROUP BY f.domain, e.ad_system, e.seller_account_id
HAVING COUNT(*) > 1;

-- Fetch failures and malformed lines
SELECT f.domain, f.outcome, f.http_status, d.code, d.line_number, d.message
FROM findings d JOIN fetches f ON f.id = d.fetch_id
WHERE d.code IN ('not_found', 'http_error', 'network_error', 'malformed_line');
```

## Notes

- Fetches use HTTPS and the `/ads.txt` path. Redirects are followed by Python's standard HTTP client.
- Requests are sequential with a small delay by default. Respect publisher infrastructure and applicable rules when choosing a domain list or scan frequency.
- Each scan creates a new fetch record. SQLite database files are local and are ignored by Git.
- The parser keeps raw lines and applies basic ads.txt record checks; it is a practical audit helper, not a full standards certification tool.

## License

MIT. See [LICENSE](LICENSE).
