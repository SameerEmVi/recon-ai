# recon-ai — operational detail

Read this when actually launching scans through the API/Docker, dealing with the
web console, or reading results out of Postgres.

## Table of contents
1. Launching scans via the web API
2. Docker stack management
3. The browser token gotcha
4. Pacing / anti-DoS knobs
5. Reading results from Postgres
6. CLI reporting & history/diff

---

## 1. Launching scans via the web API

The console runs on `127.0.0.1:8787` (loopback) and every route is bearer-gated.

```bash
TOKEN=recon-ai-local   # the compose default; override via RECON_AI_WEB_TOKEN
curl -s -X POST http://localhost:8787/api/scans \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"domain":"hackycorp.com","mode":"pentest","rate_limit":3,
       "max_concurrency":8,"max_heavy_per_host":1,"scan_resolved_ips":false}'
# → 201 {"scan_id":"...","domain":"...","status":"running","mode":"pentest"}
```

Scans run **out-of-process** (one `python -m api.worker` subprocess per scan), so
the web event loop never blocks. `GET /api/scans` lists scans (live in-memory +
DB-persisted, merged). `POST /api/scans/{id}/cancel` cancels. A frames file tails
each worker's live events into the LiveHub WebSocket for the Live Operations page.

Useful fields on `ScanCreate`: `domain`, `mode` (osint|recon|pentest or legacy
active/full/vuln), `in_scope[]`, `out_scope[]`, `max_distance`, `rate_limit`,
`max_concurrency`, `module_concurrency`, `max_heavy_per_host`, `scan_resolved_ips`,
`hybrid`, `workers`, `targets[]`, `browser_profile`, `proxy`, `ai`, `agent`.

## 2. Docker stack management

```bash
docker compose up -d                  # start (build is cached after first run)
docker compose up -d --build          # rebuild image (after code changes) + recreate
docker compose ps                     # service status
docker compose logs web --tail 40     # request log (watch for 401s / errors)
docker compose exec web bash          # shell inside the engine container
docker compose exec postgres psql -U recon -d recon   # DB shell
docker compose down                   # stop; pgdata + results volumes persist
```

The image bakes source in (`COPY . .` + editable install). After editing Python
source, either rebuild (`up -d --build`) or hot-copy for a quick test
(`docker compose cp api/foo.py web:/app/api/foo.py && docker compose restart web`)
— but rebuild to make it durable across `down`/`up`.

## 3. The browser token gotcha

The console stores the token in each browser's `localStorage` under key
`recon-ai-token`. It is **per-browser** — a different browser (or a fresh profile)
has no token and every API call returns **401**, leaving the UI stuck on loading
skeletons even though the server is fine. Symptom check: `docker compose logs web`
shows the browser's requests arriving as `401 Unauthorized`.

Fix: paste the token into the console's Settings, or run in the page's DevTools
console:
```js
localStorage.setItem('recon-ai-token', 'recon-ai-local'); location.reload();
```

## 4. Pacing / anti-DoS knobs

One `RateLimiter` per scan is the single throttling chokepoint: rps spacing +
concurrency cap + adaptive WAF backoff (×2 per block, capped ×32; a detected block
self-imposes a 1s/op baseline if no static rate was set). A bare CDN/LB header is
**not** a block signal — only a block-page body, a 429, or a WAF-product
fingerprint triggers backoff.

- `rate_limit` (req/s per bucket), `max_concurrency` (global in-flight cap),
  `module_concurrency` (max simultaneous requests to one host).
- `max_heavy_per_host` serializes expensive tools (ffuf/nuclei/katana/port scans)
  per host — keep at 1 for unknown/shared-hosting targets.
- For a fully CDN-fronted target, port scanning of resolved IPs is skipped by
  default (edge IPs are out of authorization); `scan_resolved_ips=false` is the
  safe default.

## 5. Reading results from Postgres

Postgres is the single DB (`docker compose exec postgres psql -U recon -d recon`).
Primary keys are `CHAR(32)` UUIDs. Useful tables: `scan_jobs`, `events`,
`findings`, `hosts`.

```sql
-- scans and their real event counts
SELECT id, target_domain, status, event_count FROM scan_jobs ORDER BY created_at DESC;

-- event-type distribution for one scan
SELECT type, count(*) FROM events WHERE scan_job_id = '<id>' GROUP BY type;

-- findings for one scan (category, host, title); evidence is JSON
SELECT category, host, title FROM findings WHERE scan_job_id = '<id>';
SELECT evidence FROM findings WHERE id = '<id>';   -- status/confidence/detection
```

`event.data` is JSON. For HTTP_SERVICE rows it has `server`, `status_code`,
`title`, `technologies[]`; for TECHNOLOGY rows `name`/`version`/`category`/`source`.
Note: a scan interrupted mid-run may have a stale `scan_jobs.event_count` (0) while
the real events are in the `events` table — count there if the column looks wrong.

The read-only API assemblers (`/api/overview|assets|vulns|findings`) take an
optional `?scan_id=`; without it they default to the most recent scan. The
scan **list** merges in-memory + DB scans so persisted scans survive a restart.

## 6. CLI reporting & history/diff

```bash
python -m cli.main report <domain|scan_id> --db-url <url>                 # text
python -m cli.main report <domain|scan_id> --db-url <url> --format md -O report.md
python -m cli.main history <domain> --db-url <url>                        # prior scans
python -m cli.main diff <scan_a> <scan_b> --db-url <url>                  # what changed
python -m cli.main triage <scan_id> --db-url <url>                        # LLM triage (needs key)
python -m cli.main wordlist stats --db-url <url>                          # learned KB size
```

Markdown/HTML reports can embed captured request/response **evidence** when the
server holds `RECON_AI_EVIDENCE_KEY` (at-rest Fernet encryption of bodies).
