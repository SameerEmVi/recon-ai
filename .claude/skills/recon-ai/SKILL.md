---
name: recon-ai
description: >-
  Operate the recon-ai bug-bounty reconnaissance platform in this repo — run
  authorized scans, drive the Docker/Postgres stack and web console, pick the
  right tier/modules, and read back assets, technologies and findings. Use this
  skill whenever the user wants to recon or scan a domain, enumerate subdomains,
  fingerprint a target's web stack, hunt exposed secrets/files or run
  vulnerability checks with this tool, start or query the recon-ai web UI, launch
  a scan via CLI/API/Docker, or interpret scan results — even if they don't say
  "recon-ai" by name. It also covers the hard safety rules (authorization, scope,
  rate-limiting, tiers) that every run must respect.
---

# Operating recon-ai

recon-ai is an **event-driven bug-bounty reconnaissance platform** (Python 3.12,
package `recon-ai`). It enumerates subdomains → resolves/probes live hosts →
fingerprints → does content discovery/fuzzing → optional LLM triage → structured,
evidence-backed results, with historical scan diffing.

**The one principle that governs everything:** deterministic code owns all
security-relevant decisions (scope, enumeration, probing, parsing, rate limiting,
execution); the LLM only *reasons* (triage, prioritization) and can **propose**
targets but **never decides scope**. Keep every change and every operation on the
right side of that line.

## 0. Authorization & safety — read before running anything

This tool sends real traffic to real hosts. Before launching any active scan:

- **Authorization is per-target and per-session.** Confirm the user is authorized
  to test the target *this session* — never assume it from memory or a prior run.
  OSINT/passive is lower-risk, but active probing/fuzzing/port-scanning needs
  explicit authorization.
- **For test/demo scans, use `hackycorp.com`, never `example.com`.**
- **Never design around scope, rate limits, auth, or any security control.**
  Scope is decided by `scope/engine.py::ScopeEngine.evaluate()` (deny-first:
  normalize → DENY → DISTANCE → ALLOW → default OUT). One chokepoint
  (`controller.stamp_and_publish`); the EventBus drops anything `scope_status != IN`.
- **Don't DoS.** Pace real sites. Sensible defaults for a shared-hosting or
  unknown target: `rate_limit=3`, `max_concurrency=8`, `max_heavy_per_host=1`,
  `scan_resolved_ips=false`. Adaptive WAF backoff slows automatically on block
  evidence, but set a static rate anyway for third-party sites.
- **Don't fabricate findings or report unverifiable CVEs.** The tool's statuses
  (`OBSERVED`/`POTENTIAL`/`UNCONFIRMED`/`CONFIRMED`) are deterministic — never
  promote one. If asked to "find" a named CVE, verify it exists first.
- **Secrets are redacted** before any event/log/LLM — keep it that way.

## 1. Tiers — the capability ceiling

recon-ai is tier-based; the tier is both the default module set **and** a
centrally-enforced capability ceiling (a module runs only if all its capabilities
fit the tier). Pick the lowest tier that meets the goal.

| Tier | Does | Capabilities added |
|---|---|---|
| **osint** | passive only — *technically unable* to touch the target | `PASSIVE_EXTERNAL` |
| **recon** | + resolve / probe / port-scan / crawl / fuzz | DNS, HTTP, active discovery, fuzzing, port scan |
| **pentest** | + evidence-based vulnerability checks | vulnerability checks |
| **pentest --intrusive** | + intrusive tier — needs explicit authorization | intrusive tests |

Legacy mode aliases still accepted: `active`/`full` → `pentest`; `vuln` keeps a
narrower ceiling. `--intrusive` unlocks only at `pentest` **and** with authorization.

## 2. How to run it

**Docker is the primary, preferred runtime** (Postgres is the single source of
truth; the image bundles the whole toolchain, so no Windows PATH gotchas). See
`project-docker-postgres` memory.

```bash
docker compose up -d                 # Postgres + web console → http://localhost:8787
#   token: recon-ai-local  (paste into the console, or set localStorage 'recon-ai-token')
docker compose logs -f web           # watch the engine
docker compose run --rm cli pentest <domain>    # one-off CLI scan, same DB
docker compose down                  # stop (volumes persist)
```

**CLI (inside the container, or a local env with the toolchain):**

```bash
python -m cli.main osint   <domain>          # passive only
python -m cli.main recon   <domain>          # + active enumeration
python -m cli.main pentest <domain>          # + vuln checks
python -m cli.main pentest <domain> --intrusive        # authorized intrusive
python -m cli.main scan <domain> -r 3 -c 8   # pacing: 3 req/s, 8 concurrent
python -m cli.main scan <domain> --proxy http://127.0.0.1:8080   # route via Burp
python -m cli.main modules                   # list modules / tiers
python -m cli.main report <domain|scan_id>   # render findings (text|json|md|html)
python -m cli.main history <domain> --db-url ...   # prior scans
python -m cli.main diff <scan_a> <scan_b> --db-url ...
```

Scope defaults to `[*.domain, domain]` if `--in-scope` omitted; `--out-scope`
deny always wins; `--max-distance` default 5. `--ai`/`--agent` need
`ANTHROPIC_API_KEY` + `--db-url`; everything works fully without an API key.

**Web API (token-gated, loopback by default):** `POST /api/scans`
`{domain, mode, rate_limit, max_concurrency, max_heavy_per_host, scan_resolved_ips}`
→ 201. Read-only: `GET /api/scans|overview|assets|vulns|findings|report`. Every
request needs `Authorization: Bearer <token>`.

For the full operational detail — launching scans through the API/Docker, the
browser token gotcha, and reading results out of Postgres — read
`references/operations.md`.

## 3. What a scan actually does (the pipeline)

Modules emit **Events** (12 types: SUBDOMAIN, DNS_RECORD, IP, OPEN_PORT,
HTTP_SERVICE, TECHNOLOGY, URL, ENDPOINT, PARAMETER, ANOMALY, FINDING_CANDIDATE,
EMAIL) onto an EventBus that fans out to reactive modules and dedups. Roughly:

1. **Seed enumeration** (parallel, passive): crt.sh, certspotter, subfinder,
   amass, wayback, etc. → SUBDOMAIN/URL.
2. **Resolve & probe** (recon+): dnsx → IP/DNS_RECORD; httpx_probe → HTTP_SERVICE
   (vhost-aware, keyed on hostname).
3. **Fingerprint**: httpx/Wappalyzer + heuristics → TECHNOLOGY (web stack, server).
4. **Content discovery**: ffuf (smart catch-all calibration), extfuzz
   (extension-aware), katana (crawl), gau/urlfinder (historical URLs).
5. **Analysis**: js_intel / apifinder / linkfinder / jsluice (endpoints, params,
   configs), secretfinder / trufflehog (redacted secrets), metascan (doc/image
   metadata), retirejs (vulnerable JS libs), cloud_intel (cloud assets).
6. **Port scan** (recon+): rustscan (default) / naabu → OPEN_PORT → nmap `-sV`.
7. **Vulnerability assessment** (pentest): vulnassess runs tech-aware native checks
   → evidence-backed FINDING_CANDIDATE (`vuln:<check_id>` + confidence + status).

All emission is scope-gated and rate-limited through shared chokepoints. See
`references/module-catalog.md` for the module list by group and what each produces.

## 4. Reading results

- **Web UI** (`http://localhost:8787`): Overview, Scan Management, Live Operations,
  Asset Explorer, Vulnerabilities, Findings & Triage, Pentest, Exploration Graph.
  The scan picker selects which scan's data the DB-backed pages show.
- **Findings** carry `host / title / category / severity / evidence` (evidence is
  JSON with `status`, `confidence`, detection method). Dedup key is
  `host:title:category`.
- **Interpret honestly.** Content-heavy sites (WordPress, car inventories) can
  trap crawlers in recursive paths and inflate the finding count with duplicates
  — collapse obvious repeats before reporting, and flag `confidence`/`status`
  caveats (e.g. a `text/html` "config file" is usually a soft-404; a client-side
  Google Maps key is public by design). Report what the evidence supports.
- **Postgres read** (when the UI isn't enough): query the `scan_jobs`, `events`,
  `findings`, `hosts` tables directly — `references/operations.md` has the queries.

## 5. Working on the codebase

The project `CLAUDE.md` is the authoritative architecture reference (scope engine,
rate limiter, planner, body cache, vulnscan, policy/tiers, proxy, scheduler, web
GUI). Read it before changing engine behaviour. The directory map there points to
every subsystem. Tests: `pytest` (`asyncio_mode=auto`). Never weaken a security
invariant to make something pass.
