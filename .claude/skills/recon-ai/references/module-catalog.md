# recon-ai — module catalog

Modules are the event-driven layer (`modules/`) wrapping low-level subprocess
wrappers (`recon/`) and pure-Python passive sources. Registry: `modules/registry.py`
(auto-discovery via `@register`). Load by name, flag (`passive|active|web|dns|
slow|fast`), group, or tier defaults. A module runs only if its capabilities fit
the selected tier (see the tiers table in SKILL.md).

List them live: `python -m cli.main modules` (shows the TIER column) or
`GET /api/catalog`.

## Groups

- `DEFAULT_MODULES` = subfinder, dnsx, httpx_probe
- `PASSIVE_MODULES` = crt_sh, certspotter, hackertarget, wayback (pure-Python)
- `EXTRA_PASSIVE`, `DEEP_DNS`, `WEB`, `CRAWL`, `DISCOVERY`, `CLOUD`, `ASSESS`, `FULL`
- Profiles: `fast` (passive only) · `default` · `full` · `paranoid`

## What the key modules produce

**Enumeration / DNS**
- subfinder, crt_sh, certspotter, hackertarget, amass, assetfinder, findomain,
  github_subdomains (needs `GITHUB_TOKEN`), chaos, anubis → SUBDOMAIN
- dnsx: SUBDOMAIN → IP / DNS_RECORD. puredns (massdns brute), gotator
  (permutations), tlsx (TLS SAN), hakip2host (reverse IP), zonetransfer (AXFR),
  csprecon (CSP hosts)

**Probing / fingerprint**
- httpx_probe: SUBDOMAIN/IP/OPEN_PORT → HTTP_SERVICE (vhost-aware)
- fingerprint: HTTP_SERVICE → TECHNOLOGY (httpx/Wappalyzer + heuristics; whatweb
  optional second source)

**Content discovery / crawl**
- ffuf: the single content-discovery fuzzer — smart catch-all calibration, shared
  rate; emits URL. Requires the `ffuf` binary.
- extfuzz: extension-aware neighbor files (`app.js`→`.map`/`.bak`); "a bare 200 is
  never a file" — corroboration required. Emits URL + `exposed-file:<cat>` findings.
- katana: active crawler (JSONL; XHR, forms, tech, robots/sitemap) → URL/ENDPOINT/
  PARAMETER/TECHNOLOGY
- gau, urlfinder, waymore: passive/historical URLs → URL
- paramfinder: URL/ENDPOINT → PARAMETER (producer for the PARAMETER type)

**JS / API analysis**
- js_intel: first-class JS engine — API paths, WS URLs, source maps, config
  indicators (names only), emails, tech. apifinder: JS/HTML URL+API mining +
  well-known doc paths (only live ones). linkfinder, jsluice (AST-based, method +
  params), retirejs (vulnerable JS libs → `vuln:vulnerable-js-library`, POTENTIAL)

**Secrets (redacted before any event)**
- secretfinder (regex+entropy; scans 4xx/5xx too), trufflehog (~800 detectors;
  verification OFF by default)

**Ports / services**
- rustscan (default) / naabu (opt-in): IP → OPEN_PORT. nmap: OPEN_PORT → `-sV`
  TECHNOLOGY. Port scanning is recon/pentest only; resolved-IP scanning skips
  CDN/cloud edge IPs.

**Metadata / cloud / learning**
- metascan: doc/image metadata (exiftool or pure-Python) → TECHNOLOGY/ANOMALY/
  EMAIL + `metadata-disclosure`. cloud_intel: passive cloud-asset correlation →
  TECHNOLOGY + `cloud-asset`. s3scanner/cloud_enum → `cloud-bucket`. censys
  (needs `CENSYS_API_KEY`): IP enrichment. wordlist_learner: cross-scan vocabulary
  KB (needs `--db-url`).

**Vulnerability assessment (pentest tier)**
- vulnassess (+ `vulnscan/` package): tech-aware native checks → evidence-backed
  `vuln:<check_id>` FINDING_CANDIDATE with confidence + verification status.
  Native checks: security-headers, cookie-security, info-disclosure, known-cve
  (never CONFIRMED on a version string), exposed-interface, api-exposure,
  reflected-input (benign canary → POTENTIAL, never an XSS claim), normalize-existing.
  Passive + low-impact active by default; intrusive tier off unless authorized.

**Takeover**: takeover — dangling-CNAME, HTTP-verifies before emitting
`subdomain-takeover` (confirmed→HIGH, else LOW unverified).

## Finding categories you'll see

`exposed-secret`, `exposed-file:<cat>` (backup/config/source-map/db-dump/log),
`metadata-disclosure`, `vuln:<check_id>` (security-headers, cookie-security,
exposed-interface, known-cve, …), `vuln:vulnerable-js-library`,
`subdomain-takeover`, `cloud-bucket`, `exposed-cloud-storage`, `dns-zone-transfer`.
Severity + verification status live in each finding's `evidence` JSON — report
what the status supports, don't promote it.
