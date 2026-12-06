"""
ScanController — owns the scan lifecycle.

Execution mode (--mode, persisted on the scan row): osint | active | vuln | full
  — the capability ceiling, orthogonal to AI. AI is opt-in on top of any mode:
  --no-ai (default) = deterministic; --ai = + AI triage; --agent = + agent loop.

Modules are loaded via ModuleRegistry. Two kinds:
  Seed modules     (watched_events=[]) — run in parallel at scan start
  Reactive modules (watched_events=[...]) — subscribed to EventBus, fire on events

Scope is enforced for EVERY event via stamp_and_publish(). No module, tool,
or agent action can bypass it.
"""

from __future__ import annotations

import asyncio
import logging
import urllib.parse
import uuid
from typing import TYPE_CHECKING, Any
from uuid import UUID

from events.bus import EventBus
from events.types import Event, EventType, SubdomainData
from scope.engine import ScopeEngine
from ratelimit import RateLimiter
from scope.types import Scope, ScopeStatus

if TYPE_CHECKING:
    from database.knowledge_base import KnowledgeBase
    from database.persister import Persister
    from modules.base import BaseModule

log = logging.getLogger(__name__)

# The bundled wordlists dir: `combined.txt` is the generic content-discovery list
# (ffuf's default, shared by every target) and `discovered.txt` is the auto-written
# review backlog of newly-learned paths NOT yet in the generic list. The generic
# list is never auto-merged — promotion from the backlog is a manual step.
from pathlib import Path as _Path
_WORDLIST_DIR = _Path(__file__).resolve().parent.parent / "wordlists"


class SeedOutOfScope(ValueError):
    """The requested seed domain is not IN scope — the scan must not start."""


class ScanController:
    def __init__(
        self,
        scope: Scope,
        # AI / agent settings
        ai_enabled: bool = False,
        agent_enabled: bool = False,
        # Module selection
        enabled_modules: list[str] | None = None,   # explicit list; None = defaults
        enabled_flags: list[str] | None = None,     # add all modules with these flags
        module_config: dict[str, dict[str, Any]] | None = None,
        # Persistence
        db_url: str | None = None,
        # Anthropic
        anthropic_api_key: str | None = None,
        ai_model: str = "claude-sonnet-4-6",
        max_agent_iterations: int = 20,
        agent_plan_first: bool = True,   # plan→execute: decompose the goal up front, then work the steps
        exploration_enabled: bool = True,  # build a goal-driven exploration from the scan's data at finish
        # Rate limiting (None = no static limit; adaptive WAF backoff still applies)
        rate_limit: float | None = None,
        max_concurrency: int | None = None,
        # Execution mode & capability policy (osint | active | vuln | full)
        mode: str = "pentest",
        intrusive_authorized: bool = False,
        # Adaptive Reconnaissance Planner
        plan_mode: str = "default",          # passive-first | default | aggressive
        plan_budget: int = 0,                # max module executions; 0 = unlimited
        # Result output (Central Result Aggregator → results/<domain>/)
        results_enabled: bool = True,
        out_dir: str = "results",
        # Live CLI event stream (off for MCP/background runs).
        live: bool = False,
        # Outbound proxy (Burp) + structured diagnostics.
        proxy=None,                 # net.proxy.ProxyConfig | None
        debug: bool = False,        # enable verbose structured diagnostics
        # Browser header profile — a coherent real-browser client fingerprint for
        # outbound requests (off | random | a profile name from net.headers).
        browser_profile: str = "chrome-windows",
        # Hybrid parallel scanning engine (opt-in; default path is unchanged).
        hybrid: bool = False,
        workers: int | None = None,             # worker-pool size (default 10 in hybrid)
        module_concurrency: int | None = None,  # per-target concurrency on the shared limiter
        heavy_per_host: int | None = 1,          # max heavy external tools (ffuf/nuclei/katana) per host at once
        hybrid_targets: list[str] | None = None,  # authorized subdomains to scan concurrently
        # Resolved-IP port scanning: authorize the IPs that in-scope hosts resolve
        # to as scan targets (so rustscan/naabu can run). CDN/cloud edge IPs are
        # skipped unless scan_cdn_ips is set (scanning shared provider infra is
        # out of authorization). Applies in active/full only (PORT_SCANNING gate).
        scan_resolved_ips: bool = True,
        scan_cdn_ips: bool = False,
        # Pin/adopt the scan id instead of minting a new one — used by the worker
        # process and to run a one-off tool (the pentest section's assess) against
        # a finished recon scan so its findings/evidence attach to that same scan.
        scan_id: "uuid.UUID | None" = None,
    ) -> None:
        self._scope_engine = ScopeEngine(scope)
        self._scope = scope
        self._bus = EventBus()
        # Fire-and-forget event-persistence tasks. We keep strong references so
        # (a) the GC can't drop a running task mid-write (CPython's loop holds
        # only a weak ref to a bare create_task), and (b) _flush_persist() can
        # await the whole set before we mark the scan complete, so end-of-scan
        # writes land instead of racing teardown. Mirrors EventBus._tasks.
        self._persist_tasks: set[asyncio.Task] = set()
        # per_target_concurrency (from --module-concurrency) bounds simultaneous
        # requests to any one host — applies to every scan, hybrid or not.
        self._rate_limiter = RateLimiter(
            rate_limit, max_concurrency, name="scan",
            per_target_concurrency=module_concurrency,
            heavy_per_host_concurrency=heavy_per_host,
        )
        self._hybrid = bool(hybrid)
        self._workers = workers
        self._module_concurrency = module_concurrency
        self._hybrid_targets = hybrid_targets
        self._scheduler_report = None
        self._active_scheduler = None   # live HybridScheduler during a hybrid run (for the web monitor)
        # Observe-only listeners for scheduler lifecycle events (the web live
        # monitor registers one). They can never affect scheduling — a raising
        # listener is swallowed in _on_scheduler_event.
        self._scheduler_listeners: list = []
        # Per-(target, module) execution state for the Plan board, tracked from the
        # reactive-dispatch chokepoint (works for both default and hybrid scans).
        self._module_runs: dict[tuple[str, str], str] = {}
        from recon.fetch import ResponseCache
        self._response_cache = ResponseCache()
        # Central capability policy — fail-closed on an invalid mode.
        from policy import CapabilityPolicy
        self._policy = CapabilityPolicy(mode, intrusive_authorized=intrusive_authorized)
        # Canonical tier (legacy active/full → pentest) — what the scan row records.
        self._mode = self._policy.mode
        self._disabled_modules: list[tuple[str, str]] = []
        from planner import PlannerConfig, ReconPlanner
        self._planner = ReconPlanner(
            PlannerConfig(mode=plan_mode, max_executions=plan_budget)
        )
        self._out_dir = out_dir
        from net.proxy import ProxyConfig
        self._proxy = proxy if isinstance(proxy, ProxyConfig) else ProxyConfig()
        self._debug = bool(debug)
        self._diagnostics = None   # created in run() once the out dir is known
        self._aggregator = None
        if results_enabled:
            from output import ResultAggregator
            self._aggregator = ResultAggregator(out_dir)
        self._ai_enabled = ai_enabled
        self._agent_enabled = agent_enabled
        self._enabled_modules = enabled_modules
        self._enabled_flags = enabled_flags
        self._module_config = module_config or {}
        # osint safety override: cloud_intel's optional active bucket verification
        # must never fire in a passive scan (the fetch gate also denies it).
        if mode == "osint":
            ci = {**self._module_config.get("cloud_intel", {}), "verify": False}
            self._module_config = {**self._module_config, "cloud_intel": ci}
        self._db_url = db_url
        self._anthropic_api_key = anthropic_api_key
        self._ai_model = ai_model
        self._max_agent_iterations = max_agent_iterations
        self._agent_plan_first = agent_plan_first
        self._exploration_enabled = exploration_enabled
        self._scan_id = uuid.UUID(str(scan_id)) if scan_id else uuid.uuid4()
        # Browser header profile — resolved ONCE and kept stable for the whole
        # scan (no per-request rotation). The scan id seeds 'random' so a scan
        # stays on one fingerprint and reruns reproduce. A bad name raises
        # ValueError here (fail-closed) rather than silently sending defaults.
        from net.headers import resolve as _resolve_headers
        self._headers = _resolve_headers(browser_profile, seed=str(self._scan_id))
        # Evidence-store cipher (at-rest body encryption for captured exchanges).
        # Keyed from RECON_AI_EVIDENCE_KEY; disabled (bodies not stored) when
        # unset — fail-closed. A bad key raises here rather than silently off.
        from evidence.crypto import EvidenceCipher
        self._evidence_cipher = EvidenceCipher.from_env()
        self._persister: Persister | None = None
        self._knowledge_base: "KnowledgeBase | None" = None
        # The async DB engine + the two sessions opened on it (persister, KB),
        # retained so they can be closed/disposed in the event loop at teardown
        # rather than garbage-collected at interpreter shutdown (which raises the
        # aiosqlite "greenlet is being finalized" / non-checked-in-connection warn).
        self._db_engine = None
        self._kb_session = None
        self._summary: dict[str, list] = {}
        self._scan_domain: str | None = None
        self._live = live
        # Resolved-IP port scanning + its CDN guard.
        self._scan_resolved_ips = bool(scan_resolved_ips)
        self._scan_cdn_ips = bool(scan_cdn_ips)
        # Hosts observed to be CDN/cloud-fronted (via a CNAME to a known CDN),
        # so their resolved IPs are skipped even if the IP range isn't listed.
        self._cdn_fronted_hosts: set[str] = set()
        # Modules are loaded lazily in _do_run() (setup() is async).
        self._loaded_modules: list["BaseModule"] = []

    # ── public API ────────────────────────────────────────────────────────────

    async def stamp_and_publish(self, event: Event) -> bool:
        """
        Scope-check, stamp, and publish one event.

        Every event from every source (module, tool, agent action) must pass
        through here. This is the single scope-enforcement chokepoint.
        """
        candidate = self._candidate_from(event)
        # Resolved-IP port scanning: note CDN-fronted hosts and (CDN-guarded)
        # authorize the IPs in-scope hosts resolve to, BEFORE the scope decision,
        # so an authorized IP evaluates IN and the port scanner can react.
        self._observe_for_resolved_ip_scan(event)
        decision = self._scope_engine.evaluate(
            candidate, source_distance=max(0, event.distance - 1)
        )
        event.scope_status = decision.status
        event.distance = decision.distance

        if decision.status is not ScopeStatus.IN:
            log.debug("out-of-scope (%s): %s", decision.reason, candidate)
            return False

        # Feed the planner this event's context BEFORE its handlers dispatch, so
        # technology/asset awareness reflects the event that triggered them.
        self._planner.observe(event)

        accepted = await self._bus.publish(event)

        if accepted and self._aggregator is not None:
            self._aggregator.observe(event)

        if accepted:
            if self._live:
                from cli import ui
                print(ui.event_line(event))
            self._collect_for_summary(event)
            if self._persister is not None:
                task = asyncio.create_task(self._persister.save_event(event))
                self._persist_tasks.add(task)
                task.add_done_callback(self._persist_tasks.discard)

        return accepted

    async def _flush_persist(self) -> None:
        """Await all in-flight event-persistence tasks.

        save_event() is fired as a background task per accepted event so the
        scan pipeline never blocks on the DB. This waits for whatever is still
        pending so the final writes land before the session is torn down.
        A persist task settling may spawn no further persist work, so a single
        drain of the current set is sufficient; we snapshot to avoid mutating
        the set while gathering (the done-callback discards from it).
        """
        while self._persist_tasks:
            pending = [t for t in self._persist_tasks if not t.done()]
            if not pending:
                break
            await asyncio.gather(*pending, return_exceptions=True)

    # -- end-of-scan summary ------------------------------------------------

    def _collect_for_summary(self, event: Event) -> None:
        """Record accepted events so we can print a readable summary at the end."""
        t = event.type.value
        bucket = self._summary.setdefault(t, [])
        if len(bucket) < 5000:  # bounded
            bucket.append(event.data)

    def print_summary(self) -> None:
        """Print a compact, readable, colourful summary of what the scan found."""
        from cli import ui
        s = self._summary

        def _get(d, *names):
            for n in names:
                v = getattr(d, n, None)
                if v:
                    return v
            return None

        print()
        print(ui.rule("", fg="bcyan"))
        print("  " + ui.paint(f"SCAN SUMMARY", "bcyan", bold=True)
              + "  " + ui.paint(self._scan_domain or "", "bwhite", bold=True))
        print(ui.rule("", fg="bcyan"))

        # headline counts
        order = ["SUBDOMAIN", "DNS_RECORD", "IP", "OPEN_PORT", "HTTP_SERVICE",
                 "TECHNOLOGY", "URL", "ENDPOINT", "PARAMETER", "EMAIL", "ANOMALY",
                 "FINDING_CANDIDATE"]
        fg_of = {
            "SUBDOMAIN": "cyan", "OPEN_PORT": "byellow", "HTTP_SERVICE": "bgreen",
            "TECHNOLOGY": "bmagenta", "URL": "blue", "ENDPOINT": "bcyan",
            "PARAMETER": "grey", "EMAIL": "bgreen", "FINDING_CANDIDATE": "bred",
        }
        counts = {t: len(s.get(t, [])) for t in order if s.get(t)}
        if counts:
            chips = "   ".join(
                f"{ui.paint(t.lower(), fg_of.get(t, 'white'))}="
                f"{ui.paint(n, 'bwhite', bold=True)}"
                for t, n in counts.items()
            )
            print("  " + chips)

        # subdomains
        subs = sorted({_get(d, "hostname") for d in s.get("SUBDOMAIN", [])} - {None})
        if subs:
            print("\n" + ui.section("Subdomains", len(subs)))
            for h in subs:
                print(ui.bullet(h, "cyan"))

        # open ports grouped by host
        ports: dict[str, list[int]] = {}
        for d in s.get("OPEN_PORT", []):
            ports.setdefault(getattr(d, "host", "?"), []).append(getattr(d, "port", 0))
        if ports:
            print("\n" + ui.section("Open ports"))
            for host, plist in ports.items():
                pl = ", ".join(str(p) for p in sorted(set(plist)))
                print(ui.bullet(f"{host}: {ui.paint(pl, 'byellow')}"))

        # http services
        svcs = s.get("HTTP_SERVICE", [])
        if svcs:
            print("\n" + ui.section("HTTP services", len(svcs)))
            for d in svcs:
                title = _get(d, "title") or ""
                srv = _get(d, "server") or ""
                code = getattr(d, "status_code", "?")
                code_fg = "bgreen" if str(code).startswith("2") else (
                    "byellow" if str(code).startswith("3") else "bred")
                line = (f"{ui.paint('[' + str(code) + ']', code_fg, bold=True)} "
                        f"{ui.paint(_get(d, 'url'), 'bwhite')}"
                        f"{('  ' + srv) if srv else ''}"
                        f"{('  — ' + title) if title else ''}")
                print(ui.bullet(line))

        # technologies
        techs = sorted({f"{_get(d,'name')} {getattr(d,'version','') or ''}".strip()
                        for d in s.get("TECHNOLOGY", [])} - {""})
        if techs:
            print("\n" + ui.section("Technologies", len(techs)))
            print("  " + ", ".join(ui.paint(t, "bmagenta") for t in techs))

        # emails (in-scope addresses discovered in bodies / document metadata)
        emails = sorted({_get(d, "address") for d in s.get("EMAIL", [])} - {None})
        if emails:
            print("\n" + ui.section("Emails", len(emails)))
            for addr in emails:
                print(ui.bullet(addr, "green"))

        # findings (the important bit)
        finds = s.get("FINDING_CANDIDATE", [])
        if finds:
            print("\n" + ui.warn(f"Findings ({len(finds)}):"))
            sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
            for d in sorted(finds, key=lambda d: sev_rank.get((getattr(d, "severity_hint", "") or "info").lower(), 5)):
                sev = (getattr(d, "severity_hint", "") or "info").upper()
                badge = ui.paint(f"[{sev}]", ui.sev_color(sev), bold=True)
                print(ui.bullet(f"{badge} {getattr(d,'title','')}  "
                                f"{ui.paint('(' + str(getattr(d,'host','')) + ')', 'grey')}"))

        # url / endpoint / parameter counts
        extras = []
        for t, lbl in (("URL", "URLs"), ("ENDPOINT", "endpoints"), ("PARAMETER", "parameters")):
            if s.get(t):
                extras.append(f"{ui.paint(len(s[t]), 'bwhite', bold=True)} {lbl}")
        if extras:
            print("\n" + ui.info("discovered " + " · ".join(extras)
                                 + ui.paint("  (use --db-url to inspect)", "grey", dim=True)))
        print(ui.rule("", fg="bcyan"))

    def check_seed(self, seed_domain: str):
        """Scope-evaluate the seed domain. Returns the ScopeDecision.

        The seed is the authorized starting point, but it is still a target:
        it must pass the same deny-first gate as every other candidate, so an
        out-scope rule or an in-scope list that doesn't cover it is honoured.
        """
        return self._scope_engine.evaluate(seed_domain)

    async def run(self, seed_domain: str) -> None:
        # Fail closed before ANY action (DB, seed modules, probing): the seed
        # gets the same deny-first evaluation as every other candidate.
        decision = self.check_seed(seed_domain)
        if decision.status is not ScopeStatus.IN:
            raise SeedOutOfScope(
                f"seed {seed_domain!r} is not in scope ({decision.reason}) — refusing to scan"
            )
        self._scan_domain = seed_domain
        ai_note = "AI-assisted" if self._ai_enabled else "deterministic"
        log.info("scan %s | mode %s (%s) | seed %s",
                 self._scan_id, self._mode, ai_note, seed_domain)
        log.info("rate limiter: %s", self._rate_limiter.describe())
        from cli import ui
        print(ui.kv("scan-id", self._scan_id))
        print(ui.kv("mode", f"{self._mode} ({ai_note})"))
        print(ui.kv("seed", seed_domain))
        print(ui.kv("rate-lim", self._rate_limiter.describe()))
        print(ui.kv("browser", self._headers.name if self._headers else "off"))
        if self._proxy.active or self._debug:
            print(ui.kv("proxy", self._proxy.describe()))

        # Structured diagnostics for this run (once the out dir is known).
        self._init_diagnostics(seed_domain)
        diag = self._diagnostics
        if diag is not None:
            diag.event("INFO", "scan_start", module="controller", target=seed_domain,
                       operation="run", mode=self._mode,
                       ai=self._ai_enabled, agent=self._agent_enabled)

        # Fail closed before any traffic: an explicitly-configured proxy that is
        # unreachable must STOP the scan, never silently fall back to direct.
        if self._proxy.active:
            ok, pmsg = await self._proxy.probe()
            print(ui.kv("proxy-check", pmsg))
            if diag is not None:
                diag.event("INFO" if ok else "ERROR",
                           "proxy_check" if ok else "proxy_unreachable",
                           module="controller", operation="proxy_probe",
                           error_type=None if ok else "ProxyConnectionError",
                           error_message=None if ok else pmsg)
            if not ok:
                from net.errors import ProxyConnectionError
                if diag is not None:
                    diag.summary(); diag.close()
                raise ProxyConnectionError(
                    f"configured proxy {self._proxy.url} is unreachable ({pmsg}); "
                    f"refusing to run without it (no silent direct fallback)")

        if self._db_url:
            await self._init_db()

        # Live result writing: snapshot the previous scan's domains for the diff,
        # then start a periodic writer so results populate in results/<domain>/latest/
        # DURING the scan — and a stopped / interrupted / killed scan still leaves
        # an up-to-date tree instead of nothing.
        live_task = None
        if self._aggregator is not None:
            self._aggregator.prime_baseline(seed_domain)
            live_task = asyncio.create_task(self._live_result_writer(seed_domain))

        failed = False
        try:
            if self._hybrid:
                await self._do_run_hybrid(seed_domain)
            else:
                await self._do_run(seed_domain)
        except BaseException as exc:
            # BaseException so a cancelled/interrupted scan is not recorded as
            # complete either.
            failed = True
            if diag is not None:
                import traceback
                cancelled = isinstance(exc, asyncio.CancelledError)
                diag.event("ERROR", "scan_cancelled" if cancelled else "scan_failed",
                           module="controller", operation="run",
                           error_type="UnexpectedError" if not cancelled else "Cancelled",
                           error_message=str(exc),
                           stack_trace=None if cancelled else traceback.format_exc())
            raise
        finally:
            # 1. Stop the live writer; the final write() below supersedes it.
            if live_task is not None:
                live_task.cancel()
                try:
                    await live_task
                except BaseException:
                    pass
            # 2. Record the scan outcome in the DB.
            if self._persister:
                # Drain in-flight event writes before recording the outcome, so
                # end-of-scan emissions (vulnassess/cloud_intel at finish()) are
                # persisted rather than cut off by teardown.
                await self._flush_persist()
                if failed:
                    await self._persister.scan_fail(self._scan_id)
                else:
                    await self._persister.scan_end(self._scan_id, self._bus.seen_count)
                    # Build the goal-driven exploration from this scan's real data
                    # (deterministic, idempotent; the LLM planner is the optional
                    # enhancement). Guarded — a failure never affects the scan.
                    if self._exploration_enabled:
                        try:
                            from exploration.bridge import build_from_scan
                            run = await build_from_scan(
                                self._persister._scan_repo._s, scan_job_id=self._scan_id,
                                target=seed_domain, mode=self._mode)
                            if run is not None:
                                print(ui.info(f"exploration built → {run.id}"))
                        except Exception as exc:
                            log.debug("exploration build failed: %s", exc)
            # 3. Summary + planner stats — ALWAYS, so a stopped scan still reports.
            try:
                self.print_summary()
                pstats = self._planner.stats
                if pstats["skipped"] or self._planner.config.mode != "default":
                    print("\n" + ui.section("Planner", f"{pstats['mode']}"))
                    print(ui.info(
                        f"considered {pstats['considered']} · ran {pstats['ran']} · "
                        f"skipped {pstats['skipped']} · cost {pstats['cost_spent']}"))
                    for reason, n in sorted(pstats["skip_reasons"].items(), key=lambda kv: -kv[1])[:6]:
                        print(ui.bullet(f"{ui.paint(str(n), 'byellow')} skipped — {reason}", "grey"))
                print(ui.ok(ui.paint(
                    f"{'stopped' if failed else 'done'} — {self._bus.seen_count} events total",
                    "bgreen", bold=True)))
            except Exception as exc:
                log.debug("summary printing failed: %s", exc)
            # 4. Final result write — ALWAYS (normal, interrupted, or crashed), so a
            # stopped scan still leaves a complete tree (history snapshot + latest + diff).
            if self._aggregator is not None:
                try:
                    import os as _os
                    scan_dir = self._aggregator.write(seed_domain)
                    base = _os.path.dirname(_os.path.dirname(scan_dir))
                    print(ui.ok(f"results written → {scan_dir}"))
                    print(ui.info(f"latest → {_os.path.join(base, 'latest')}"))
                except Exception as exc:
                    log.error("failed to write results: %s", exc)
            # Learning backlog: write newly-learned path tokens NOT already in the
            # generic wordlist to wordlists/discovered.txt for manual review. The
            # generic combined.txt is never auto-merged — promotion stays manual.
            if self._knowledge_base is not None:
                try:
                    generic = _WORDLIST_DIR / "combined.txt"
                    backlog = _WORDLIST_DIR / "discovered.txt"
                    n = await self._knowledge_base.export_discovered_paths(
                        str(backlog),
                        exclude_file=str(generic) if generic.is_file() else None,
                    )
                    print(ui.info(f"discovered-paths backlog → {backlog} "
                                  f"({n} new to review; promote into combined.txt manually)"))
                except Exception as exc:
                    log.debug("discovered-paths backlog export failed: %s", exc)
            # 5. Diagnostics close + summary.
            if diag is not None:
                if not failed:
                    diag.event("INFO", "scan_complete", module="controller",
                               operation="run", events=self._bus.seen_count)
                s = diag.summary()
                diag.close()
                if s.get("total_errors"):
                    print(ui.warn(f"diagnostics: {s['total_errors']} error(s) logged → "
                                  f"{diag.directory}"))
                elif self._debug:
                    print(ui.info(f"diagnostics → {diag.directory}"))
            # 6. Close DB sessions + dispose the engine IN the event loop, so its
            #    connection pool is returned cleanly instead of being finalized by
            #    the GC at shutdown (the aiosqlite greenlet/non-checked-in warning).
            await self._teardown_db()

    async def _do_run_hybrid(self, seed_domain: str) -> None:
        """Opt-in hybrid pass: scan multiple authorized subdomains concurrently
        under the worker pool, each seeded into the EXISTING bus + module system
        (the whole cascade is reused, not reimplemented). Scope is enforced per
        target through the same chokepoint; request concurrency stays governed by
        the shared RateLimiter."""
        from scheduler.engine import HybridScheduler, ModuleSpec
        from scheduler.integration import build_subdomain_runner

        # Load + subscribe reactive modules so a seeded SUBDOMAIN triggers the
        # per-host chain (dnsx/httpx_probe/web/…). Seed enumeration modules are
        # not run — the authorized targets ARE the subdomains.
        await self._load_and_setup_modules()
        await self._persist_scan_domain(seed_domain)   # backfill (same as the default path)
        targets = self._hybrid_targets or [seed_domain]

        scheduler = HybridScheduler(
            scan_id=self._scan_id,
            scope_engine=self._scope_engine,
            module_specs=[ModuleSpec("pipeline")],   # one job per target; the bus owns module order
            module_runner=build_subdomain_runner(self),
            max_workers=self._workers or 10,
            persister=self._persister,
            limiter=self._rate_limiter,
            on_event=self._on_scheduler_event,
        )
        self._active_scheduler = scheduler   # expose live pool stats to the web monitor
        from cli import ui
        print(ui.kv("hybrid", f"{len(targets)} target(s), {scheduler._pool.max_workers} workers"))
        self._scheduler_report = await scheduler.run(targets)

        # Let the per-host cascades settle, run finish() emissions, settle again.
        await self._bus.drain()
        for module in self._loaded_modules:
            try:
                await module.finish()
            except Exception as exc:
                log.error("module %s finish() raised: %s", module.name, exc)
        await self._bus.drain()
        await self._finalize_module_progress()

        # Unified §12 report (printed now; persisted jobs/events carry the rest).
        diag_dir = getattr(self._diagnostics, "directory", None)
        print("\n" + scheduler.report_text(proxy=self._proxy, diagnostics_dir=diag_dir))

    async def _persist_scan_domain(self, seed_domain: str) -> None:
        """Backfill the scan row's target_domain. The row is created with an empty
        domain at scan_start (the seed isn't known yet there), so both the default
        and hybrid paths call this once the seed is in hand — otherwise the DB
        scan row (and every web assembler that reads it) has a blank domain."""
        if not self._persister:
            return
        try:
            from sqlalchemy import update
            from database.models import ScanJob
            await self._persister._scan_repo._s.execute(
                update(ScanJob)
                .where(ScanJob.id == self._scan_id)
                .values(target_domain=seed_domain)
            )
            await self._persister._scan_repo._s.commit()
        except Exception as exc:
            log.debug("persist scan domain failed: %s", exc)

    def add_scheduler_listener(self, callback) -> None:
        """Register an observe-only async callback `callback(name, payload)` for
        scheduler lifecycle events (the web live monitor uses this to stream the
        plan/progress board). Listeners never affect scheduling."""
        self._scheduler_listeners.append(callback)

    async def _on_scheduler_event(self, name: str, payload: dict) -> None:
        """Fan a scheduler event onto the diagnostics stream + any registered
        observers (never raises; an observer failure can't break scheduling)."""
        if self._diagnostics is not None:
            try:
                self._diagnostics.event(
                    "INFO", name, module="scheduler", operation="hybrid",
                    **{k: v for k, v in payload.items()
                       if k in ("target", "module", "status", "correlation_id")},
                )
            except Exception as exc:
                log.debug("scheduler event %s not logged: %s", name, exc)
        for cb in self._scheduler_listeners:
            try:
                await cb(name, payload)
            except Exception as exc:
                log.debug("scheduler listener failed for %s: %s", name, exc)

    # ── per-(target, module) progress for the Plan board ──────────────────────
    # The hybrid scheduler persists only one 'pipeline' job per target; the real
    # module activity happens in the reactive cascade. We track it here at the
    # single dispatch chokepoint so BOTH default and hybrid scans light up the
    # Plan board, surviving reloads (persisted) and streaming live. Observe-only:
    # it never gates dispatch, scope, or rate limiting.

    def _event_target(self, event: Event) -> str:
        """Normalized host an event pertains to (the Plan board's target key)."""
        return (self._candidate_from(event) or "").strip().lower().rstrip(".")

    async def _emit_module_progress(
        self, name: str, target: str, module: str, status: str,
        *, error: str | None = None,
    ) -> None:
        payload: dict = {"target": target, "module": module, "status": status}
        if error:
            payload["error"] = error
        for cb in self._scheduler_listeners:          # live fan-out (web monitor)
            try:
                await cb(name, payload)
            except Exception as exc:
                log.debug("module-progress listener failed: %s", exc)
        if self._persister:                            # persist so it survives reload
            try:
                await self._persister.record_module_job(
                    self._scan_id, target, module, status, error=error)
            except Exception as exc:
                log.debug("module-progress persist failed: %s", exc)

    async def _note_module_running(self, module: str, event: Event) -> None:
        target = self._event_target(event)
        if not target:
            return
        key = (target, module)
        if self._module_runs.get(key):                 # already RUNNING/FAILED — don't thrash
            return
        self._module_runs[key] = "RUNNING"
        await self._emit_module_progress("module_started", target, module, "RUNNING")

    async def _note_module_failed(self, module: str, event: Event, exc: Exception) -> None:
        target = self._event_target(event)
        if not target:
            return
        self._module_runs[(target, module)] = "FAILED"
        await self._emit_module_progress(
            "module_failed", target, module, "FAILED", error=str(exc)[:500])

    async def _finalize_module_progress(self) -> None:
        """At scan end, flip every still-RUNNING (target, module) to COMPLETED —
        a reactive module is 'done' with a host only once the cascade has settled.
        FAILED entries are left as-is. Never raises."""
        for (target, module), state in list(self._module_runs.items()):
            if state == "RUNNING":
                self._module_runs[(target, module)] = "COMPLETED"
                await self._emit_module_progress(
                    "module_completed", target, module, "COMPLETED")

    async def _live_result_writer(self, domain: str, interval: float = 10.0) -> None:
        """Periodically flush the aggregator's current tree to results/<domain>/latest/
        so results populate live during the scan (subdomains/hosts/URLs appear as
        they're found) and a stopped/killed scan still leaves an up-to-date snapshot.
        Cancelled by run()'s finally; never crashes the scan."""
        if self._aggregator is None:
            return
        while True:
            await asyncio.sleep(interval)
            try:
                self._aggregator.write_live(domain)
            except Exception as exc:
                log.debug("live result write failed: %s", exc)

    # ── properties ────────────────────────────────────────────────────────────

    @property
    def scan_id(self) -> UUID:
        return self._scan_id

    @property
    def bus(self) -> EventBus:
        return self._bus

    @property
    def scope_engine(self) -> ScopeEngine:
        return self._scope_engine

    @property
    def knowledge_base(self) -> "KnowledgeBase | None":
        """Persistent reconnaissance learning system (only when --db-url is given)."""
        return self._knowledge_base

    @property
    def scan_domain(self) -> str | None:
        """The seed domain of this scan (available once run() has started)."""
        return self._scan_domain

    @property
    def rate_limiter(self) -> RateLimiter:
        """Shared, WAF-aware rate limiter — used by every module, wrapper, and tool."""
        return self._rate_limiter

    @property
    def planner(self):
        """Adaptive Reconnaissance Planner deciding which modules run."""
        return self._planner

    @property
    def response_cache(self):
        """Shared per-scan HTTP body cache — one GET per URL, fanned out to
        every body-consuming module (see recon.fetch.ResponseCache)."""
        return self._response_cache

    @property
    def aggregator(self):
        """Central Result Aggregator (None when --no-results). Modules may attach
        a report section to its single writer (see ResultAggregator.attach_*)."""
        return self._aggregator

    @property
    def policy(self):
        """The scan's central CapabilityPolicy (mode/capability enforcement)."""
        return self._policy

    @property
    def proxy(self):
        """The scan's outbound ProxyConfig (Burp/explicit proxy + TLS trust)."""
        return self._proxy

    @property
    def headers(self):
        """The scan's browser HeaderProfile (None when off). Applied to every
        outbound request by BaseModule.http_client and the httpx prober."""
        return self._headers

    @property
    def evidence_cipher(self):
        """The scan's EvidenceCipher (at-rest body encryption for the evidence
        store; disabled when RECON_AI_EVIDENCE_KEY is unset)."""
        return self._evidence_cipher

    @property
    def persister(self):
        """The scan's Persister (None when no --db-url). Read-only accessor so
        tools/modules can store evidence without reaching a private attribute."""
        return self._persister

    @property
    def scheduler_report(self):
        """The hybrid engine's SchedulerReport (None unless a --hybrid run ran)."""
        return self._scheduler_report

    @property
    def live_pool_stats(self):
        """Live worker-pool stats during a hybrid run (None otherwise) — read by
        the web live monitor. Never raises."""
        sch = self._active_scheduler
        if sch is None:
            return None
        try:
            return sch.pool_stats()
        except Exception:
            return None

    @property
    def diagnostics(self):
        """The scan's DiagnosticsLogger (None until run() starts; NOOP via
        diagnostics.get_diagnostics under a mock controller)."""
        return self._diagnostics

    @property
    def ai_enabled(self) -> bool:
        return self._ai_enabled

    @property
    def agent_enabled(self) -> bool:
        return self._agent_enabled

    # ── internals ─────────────────────────────────────────────────────────────

    def _init_diagnostics(self, seed_domain: str) -> None:
        """Create the per-run DiagnosticsLogger under results/<domain>/run-<id>/.

        Created when results are enabled, debug is on, or a proxy is active —
        otherwise left None (get_diagnostics yields the NOOP logger)."""
        if not (self._aggregator is not None or self._debug or self._proxy.active):
            return
        import os
        import re
        safe = re.sub(r"[^A-Za-z0-9._-]", "_", seed_domain or "scan")[:80]
        base = os.path.join(self._out_dir, safe, f"run-{self._scan_id}")
        from diagnostics.logger import DiagnosticsLogger
        try:
            self._diagnostics = DiagnosticsLogger(
                str(self._scan_id), base, proxy=self._proxy.describe(),
                debug=self._debug)
        except Exception as exc:  # never let diagnostics setup break a scan
            log.warning("diagnostics disabled: %s", exc)
            self._diagnostics = None

    async def attach_persistence(self) -> None:
        """Open the DB engine/session + persister (+ KB) WITHOUT recording a scan
        row. Used by `_init_db` (which then records the scan) and by a one-off
        tool run that attaches to an EXISTING scan — the pentest section, where
        `scan_id` was set to the finished recon scan so new findings/evidence
        land under it. Idempotent-safe: call once, pair with `_teardown_db`."""
        from database.persister import Persister
        from database.session import init_db, make_engine, make_session_factory
        engine = make_engine(self._db_url)  # type: ignore[arg-type]
        await init_db(engine)                   # create_all is harmless if tables exist
        self._db_engine = engine                # retained for clean teardown
        factory = make_session_factory(engine)
        session = factory()
        self._persister = Persister(session)
        # The knowledge base is cross-scan; give it its own session on the same
        # engine so its (lock-serialized) writes never interleave with the
        # persister's on a single shared AsyncSession.
        from database.knowledge_base import KnowledgeBase
        self._kb_session = factory()
        self._knowledge_base = KnowledgeBase(self._kb_session)

    async def _init_db(self) -> None:
        await self.attach_persistence()
        scope_config = {
            "in_scope": [r.raw for r in self._scope.in_scope],
            "out_scope": [r.raw for r in self._scope.out_scope],
            "max_distance": self._scope.max_distance,
        }
        await self._persister.scan_start(
            self._scan_id,
            domain="",
            scope_config=scope_config,
            # Persist the real recon execution mode (osint | active | vuln | full).
            # Whether AI ran is an orthogonal axis, recorded in AiAssessment.
            mode=self._mode,
        )

    async def _teardown_db(self) -> None:
        """Close the persister + KB sessions and dispose the async engine, each
        guarded so teardown never raises (and is a no-op without a DB). Disposing
        here — on the loop — returns pooled connections cleanly; leaving it to GC
        is what triggered the aiosqlite 'greenlet is being finalized' warning."""
        for session in (getattr(self._persister, "_session", None), self._kb_session):
            if session is not None:
                try:
                    await session.close()
                except Exception as exc:
                    log.debug("db session close failed: %s", exc)
        if self._db_engine is not None:
            try:
                await self._db_engine.dispose()
            except Exception as exc:
                log.debug("db engine dispose failed: %s", exc)
            self._db_engine = None

    async def _load_and_setup_modules(self) -> tuple[list["BaseModule"], list["BaseModule"]]:
        """
        Instantiate modules via registry, call setup(), subscribe reactive ones
        to the EventBus.

        Returns (seed_modules, reactive_modules).
        Modules whose setup() returns False are disabled and excluded.
        """
        from modules.registry import ModuleRegistry

        instances = ModuleRegistry.load_defaults(
            controller=self,
            extra_names=self._enabled_modules,
            extra_flags=self._enabled_flags,
            module_config=self._module_config,
        ) if self._enabled_modules is None and self._enabled_flags is None else (
            ModuleRegistry.load(
                names=self._enabled_modules,
                flags=self._enabled_flags,
                controller=self,
                module_config=self._module_config,
            )
        )

        # ── central capability-policy filter (strict, before setup) ───────────
        # A module whose behaviour-audited capabilities exceed the selected mode
        # is dropped here — never set up, never subscribed, so it cannot run. This
        # is the primary enforcement; the runtime gates in BaseModule are backup.
        permitted: list["BaseModule"] = []
        self._disabled_modules = []
        for module in instances:
            ok, reason = self._policy.module_allowed(type(module))
            if ok:
                permitted.append(module)
            else:
                self._disabled_modules.append((module.name, reason))
                log.info("[policy] module disabled by mode '%s': %s — %s",
                         self._mode, module.name, reason)
        instances = permitted

        active: list["BaseModule"] = []
        for module in instances:
            ok = await module.setup()
            if ok:
                active.append(module)
                log.debug("module enabled: %s", module.name)
            else:
                log.info("module disabled (setup returned False): %s", module.name)

        seed = [m for m in active if not m.watched_events]
        reactive = [m for m in active if m.watched_events]

        # Subscribe reactive modules to the bus.
        for module in reactive:
            for etype_str in module.watched_events:
                try:
                    etype = EventType(etype_str)
                except ValueError:
                    log.warning("module %s has unknown watched_event %r", module.name, etype_str)
                    continue

                async def _handler(event: Event, m: "BaseModule" = module) -> None:
                    # Adaptive planner decides whether this module is worth
                    # running for this event. Scope + rate limiting still apply
                    # to whatever it approves.
                    dec = self._planner.evaluate(m, event)
                    if not dec.run:
                        log.debug("[plan] skip %s", dec.explain())
                        return
                    await self._note_module_running(m.name, event)
                    try:
                        await m.handle_event(event)
                    except Exception as exc:
                        log.error("module %s raised on %s: %s", m.name, event.type, exc)
                        await self._note_module_failed(m.name, event, exc)

                self._bus.subscribe(etype, _handler)

        self._loaded_modules = active
        seed_names = [m.name for m in seed]
        reactive_names = [m.name for m in reactive]
        log.info("modules: seed=%s  reactive=%s", seed_names, reactive_names)
        from cli import ui
        print(ui.kv("mode", self._policy.describe()))
        print(ui.kv("seed mods", ", ".join(seed_names) or "(none)"))
        print(ui.kv("react mods", ", ".join(reactive_names) or "(none)"))
        if self._disabled_modules:
            shown = ", ".join(f"{n} ({r.split('(')[0].strip()})"
                               for n, r in self._disabled_modules[:12])
            more = "" if len(self._disabled_modules) <= 12 else f" … +{len(self._disabled_modules)-12}"
            print(ui.kv("disabled", f"{shown}{more}"))
        print(ui.kv("intrusive", "enabled" if self._policy.allows("INTRUSIVE_TEST") else "disabled"))
        return seed, reactive

    async def _do_run(self, seed_domain: str) -> None:
        # Load modules and subscribe reactive ones — MUST happen before any
        # events flow so reflexes are in place for the seed event.
        seed_modules, _reactive_modules = await self._load_and_setup_modules()

        if self._live:
            from cli import ui
            print("\n" + ui.rule("live events") + "\n")

        # Patch DB record with actual domain.
        await self._persist_scan_domain(seed_domain)

        # Publish seed event (pre-stamped IN — it's the authorized starting point).
        seed = Event.create(
            EventType.SUBDOMAIN,
            SubdomainData(hostname=seed_domain, source="seed"),
            scan_job_id=self._scan_id,
            source_tool="seed",
            distance=0,
        )
        seed.scope_status = ScopeStatus.IN
        seed.distance = 1
        await self._bus.publish(seed)
        if self._persister:
            await self._persister.save_event(seed)

        # Run seed modules the planner approves for the selected mode, in parallel.
        approved_seeds = [m for m in seed_modules if self._planner.allow_seed(m).run]
        skipped = [m.name for m in seed_modules if m not in approved_seeds]
        if skipped:
            log.info("[plan] seed modules skipped (%s mode): %s",
                     self._planner.config.mode, ", ".join(skipped))
        if approved_seeds:
            # return_exceptions=True so one seed module raising (e.g. a subprocess
            # cleanup ProcessLookupError on a timeout-race) can never abort the
            # whole scan — mirrors the reactive drain's isolation. Log, don't crash.
            results = await asyncio.gather(
                *[
                    asyncio.create_task(m.run(seed_domain, self._scan_id))
                    for m in approved_seeds
                ],
                return_exceptions=True,
            )
            for mod, res in zip(approved_seeds, results):
                if isinstance(res, BaseException) and not isinstance(res, asyncio.CancelledError):
                    log.error("seed module %s failed: %r", mod.name, res)

        # Wait for the reactive cascade (subdomain→resolve→probe→fuzz, incl. slow
        # modules like ffuf) to go quiescent before teardown. Replaces
        # a fixed 0.2s sleep that cancelled in-flight reactive tasks.
        await self._bus.drain()

        # Call finish() on every module. Some modules (cloud_intel, vulnassess)
        # emit their accumulated results here, so drain once more afterwards to
        # flush those emissions (and their reactive/persist tasks) before teardown.
        for module in self._loaded_modules:
            try:
                await module.finish()
            except Exception as exc:
                log.error("module %s finish() raised: %s", module.name, exc)
        await self._bus.drain()
        await self._finalize_module_progress()

        # Phase 3a: LLM correlation & intelligence (works without a DB — operates
        # on the aggregator's in-memory structured evidence, attached to the writer).
        if self._ai_enabled and self._anthropic_api_key and self._aggregator is not None:
            await self._run_intelligence(seed_domain)
        elif self._ai_enabled and not self._anthropic_api_key:
            log.warning("--ai set but ANTHROPIC_API_KEY not found — intelligence skipped")

        # Phase 3b: DB-backed LLM triage (host/finding annotation).
        if self._ai_enabled and self._persister and self._anthropic_api_key:
            await self._run_triage(seed_domain)
        elif self._ai_enabled and not self._persister and self._anthropic_api_key:
            log.info("--ai without --db-url: intelligence ran, DB triage skipped")

        # Phase 4: constrained agent loop.
        if self._agent_enabled and self._persister and self._anthropic_api_key:
            await self._run_agent(seed_domain)
        elif self._agent_enabled and not self._anthropic_api_key:
            log.warning("--agent set but ANTHROPIC_API_KEY not found — agent skipped")
        elif self._agent_enabled and not self._persister:
            log.warning("--agent requires --db-url — agent skipped")

    async def _run_intelligence(self, target_domain: str) -> None:
        """LLM correlation pass over the aggregator's structured evidence.
        Read-only reasoning: it produces leads and attaches them to the writer,
        it never takes a recon action or touches scope."""
        agg = self._aggregator
        if agg is None:
            return
        from ai.correlate import (
            IntelligenceAnalyst,
            render_intelligence_txt,
            render_summary_sections,
        )
        try:
            analyst = IntelligenceAnalyst(
                api_key=self._anthropic_api_key,  # type: ignore[arg-type]
                model=self._ai_model,
            )
            diff_new = agg.new_domains_vs_latest(target_domain)
            report = await analyst.analyze(agg, target=target_domain, diff_new=diff_new)
        except Exception as exc:
            log.error("intelligence pass failed: %s", exc)
            return

        if report.is_empty:
            log.info("intelligence: no verifiable leads produced")
            return

        agg.attach_intelligence(
            render_intelligence_txt(report), render_summary_sections(report)
        )
        try:
            from cli import ui
            print(ui.paint("\n  LLM INTELLIGENCE", "bcyan", bold=True))
            for f in report.findings[:8]:
                print(f"  [{f.interest}] {f.title}  ({f.status}/{f.confidence})")
            if report.recommended_next:
                print(ui.info("next recon → " + ", ".join(
                    n.module for n in report.recommended_next[:5])))
            if report.dropped:
                print(ui.info(f"{report.dropped} unverifiable model claim(s) discarded"))
        except Exception:
            pass

    async def _run_triage(self, target_domain: str) -> None:
        from ai.triage import Triage
        assert self._persister is not None
        triage = Triage(
            api_key=self._anthropic_api_key,  # type: ignore[arg-type]
            host_repo=self._persister._host_repo,
            finding_repo=self._persister._finding_repo,
            assessment_repo=self._persister._assessment_repo,
            model=self._ai_model,
        )
        try:
            report = await triage.assess_scan(self._scan_id, target_domain)
            print(report.print_summary())
        except Exception as exc:
            log.error("triage failed: %s", exc)

    async def _run_agent(self, target_domain: str) -> None:
        import anthropic
        from agent.approval import ApprovalGate, ApprovalMode
        from agent.loop import AgentLoop
        from agent.stopping import StoppingConditions
        from agent.tools import build_tool_registry
        from ai.assessor import Assessor

        assert self._persister is not None
        client = anthropic.AsyncAnthropic(api_key=self._anthropic_api_key)
        assessor = Assessor(client, model=self._ai_model)

        # Skill library (optional): feed role-relevant methodology into the loop.
        # Declared tools/capabilities are intersected with the mode ceiling inside
        # the selector, so a skill can never widen what the agent may do.
        skill_library = skill_stats = None
        mode_caps: set[str] = set()
        try:
            import os as _os

            from agentskills import SkillLibrary, SkillStatsStore
            from policy import get_policy

            skills_dir = _os.environ.get("RECON_AI_SKILLS_DIR", "skills")
            if _os.path.isdir(skills_dir):
                skill_library = SkillLibrary(skills_dir)
                skill_stats = SkillStatsStore(skills_dir)
            mode_caps = set(get_policy(self).allowed_capabilities)
        except Exception as exc:
            log.debug("skill library unavailable: %s", exc)

        loop = AgentLoop(
            controller=self,
            host_repo=self._persister._host_repo,
            finding_repo=self._persister._finding_repo,
            assessment_repo=self._persister._assessment_repo,
            assessor=assessor,
            stopping=StoppingConditions(max_iterations=self._max_agent_iterations),
            approval_gate=ApprovalGate(ApprovalMode.AUTO),
            tool_registry=build_tool_registry(self),
            max_iterations=self._max_agent_iterations,
            skill_library=skill_library,
            skill_stats=skill_stats,
            agent_role="worker",
            mode_capabilities=mode_caps,
            plan_first=self._agent_plan_first,
        )

        from cli import ui
        _mode = "plan→execute" if self._agent_plan_first else "reactive"
        print(ui.info(
            f"agent starting ({_mode}, max_iterations={self._max_agent_iterations})"
        ))
        try:
            result = await loop.run(self._scan_id, target_domain)
            if getattr(result, "plan", None) is not None and result.plan.created:
                print(ui.info(
                    f"agent plan: {len(result.plan.steps)} step(s) — "
                    f"{result.plan.pending_count} unrun at stop"
                ))
            print(
                f"[recon-ai] agent stopped: reason={result.stop_reason}  "
                f"iterations={result.iterations}  new_events={result.total_new_events}"
            )
        except Exception as exc:
            log.error("agent loop failed: %s", exc)

    def _observe_for_resolved_ip_scan(self, event: Event) -> None:
        """Operator opt-in (default-on): authorize the IPs that in-scope hosts
        resolve to, so the port scanner (rustscan/naabu) can run against them.

        Deny-first and the distance bound are untouched — authorization only
        reaches the ALLOW step of the scope engine. Gated to modes where port
        scanning is permitted (active/full), and CDN/cloud edge IPs are skipped
        unless the operator set scan_cdn_ips (scanning shared provider infra is
        out of authorization). CDN detection uses the IP range and any CNAME to
        a known CDN seen for the host.
        """
        if not self._scan_resolved_ips:
            return
        try:
            from policy import CAP_PORT_SCANNING
            if not self._policy.allows(CAP_PORT_SCANNING):
                return   # no port scanning in this mode → nothing to authorize
        except Exception:
            return

        d = event.data
        etype = event.type.value

        # Track CDN-fronted hosts from CNAME chains (best-effort, before the IP).
        if etype == "DNS_RECORD" and getattr(d, "record_type", "").upper() == "CNAME":
            from recon.cdncheck import cdn_provider_for_cname
            if cdn_provider_for_cname(getattr(d, "value", "") or ""):
                host = (getattr(d, "hostname", "") or "").strip().lower().rstrip(".")
                if host:
                    self._cdn_fronted_hosts.add(host)
            return

        if etype != "IP":
            return
        ip = (getattr(d, "address", "") or "").strip()
        if not ip:
            return
        host = (getattr(d, "resolved_from", "") or "").strip().lower().rstrip(".")

        from recon.cdncheck import cdn_provider_for_ip
        provider = cdn_provider_for_ip(ip)
        if provider is None and host and host in self._cdn_fronted_hosts:
            provider = "cdn-cname"
        if provider is not None and not self._scan_cdn_ips:
            log.info("resolved-IP scan: skipping CDN/cloud IP %s (%s) from %s "
                     "— use --scan-cdn-ips to override", ip, provider, host or "?")
            return
        if self._scope_engine.authorize_ip(ip):
            log.info("resolved-IP scan: authorized %s (resolved from %s) for port scanning",
                     ip, host or "?")

    @staticmethod
    def _candidate_from(event: Event) -> str:
        d = event.data
        if hasattr(d, "hostname"):
            return d.hostname
        if hasattr(d, "address"):
            addr = d.address
            # EmailData.address is user@domain → scope it by its domain so the
            # gate drops out-of-scope (third-party) addresses. IpData.address
            # (never contains '@') is returned as-is.
            if isinstance(addr, str) and "@" in addr:
                return addr.rsplit("@", 1)[-1]
            return addr
        if hasattr(d, "host"):
            return d.host
        if hasattr(d, "url"):
            return urllib.parse.urlparse(d.url).hostname or ""
        return ""
