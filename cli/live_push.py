"""Stream a CLI scan's live frames to a running web console (``--live-ui``).

Normally only API/UI-launched scans appear in the Live Monitor, because the
server taps the EventBus *inside its own process*. A CLI scan runs standalone, so
it was invisible there. This pushes the same frames the web server produces
(`api.ws.attach_live_monitor`) to the server over HTTP, which relays them to the
hub — so a scan started anywhere shows up live.

Design choice (HTTP push, not a shared file): it works across a container
boundary (server in Docker, CLI on the host) where a shared-filesystem approach
would not. It is **best-effort and never affects the scan**: no token / server
unreachable / web deps absent ⇒ it quietly no-ops and the scan runs exactly as
before.

Env:
  RECON_AI_WEB_TOKEN   bearer token of the target console (required to push)
  RECON_AI_API         console base URL (default http://127.0.0.1:8787)
"""

from __future__ import annotations

import asyncio
import logging
import os
from contextlib import asynccontextmanager

log = logging.getLogger("cli.live_push")

_BATCH = 200          # frames per POST
_QUEUE_MAX = 5000     # bounded; overflow is dropped (UI can refetch via REST)


def _is_terminal(frame: dict) -> bool:
    return (frame.get("kind") == "lifecycle"
            and str(frame.get("event", "")).startswith("scan_")
            and frame.get("event") != "scan_started")


class _Pusher:
    def __init__(self, client, base_url, token, scan_id, domain, mode):
        self._client = client
        self._url = f"{base_url}/api/scans/{scan_id}/ingest"
        self._headers = {"Authorization": f"Bearer {token}"}
        self._domain = domain
        self._mode = mode
        self._q: asyncio.Queue = asyncio.Queue(maxsize=_QUEUE_MAX)
        self._disabled = False

    async def publish(self, frame: dict) -> None:
        try:
            self._q.put_nowait(frame)
        except asyncio.QueueFull:
            pass   # never block the scan on a slow/absent console

    async def _post(self, frames: list[dict]) -> None:
        if self._disabled or not frames:
            return
        try:
            await self._client.post(
                self._url, headers=self._headers,
                json={"domain": self._domain, "mode": self._mode, "frames": frames},
            )
        except Exception as exc:                       # noqa: BLE001 - best-effort
            self._disabled = True
            log.warning("--live-ui: push failed (%s); continuing without live UI", exc)

    async def drain(self) -> None:
        """Relay frames until a terminal lifecycle frame is flushed, then stop."""
        while True:
            frame = await self._q.get()
            batch = [frame]
            while len(batch) < _BATCH:
                try:
                    batch.append(self._q.get_nowait())
                except asyncio.QueueEmpty:
                    break
            await self._post(batch)
            if any(_is_terminal(f) for f in batch):
                return


@asynccontextmanager
async def maybe_live_ui(controller, *, enabled: bool, domain: str, mode: str):
    """Attach a live-frame push for the duration of the scan, if enabled and a
    console is reachable; otherwise a transparent no-op."""
    if not enabled:
        yield
        return

    token = os.environ.get("RECON_AI_WEB_TOKEN")
    base = os.environ.get("RECON_AI_API", "http://127.0.0.1:8787").rstrip("/")
    if not token:
        log.warning("--live-ui: RECON_AI_WEB_TOKEN not set; skipping live push")
        yield
        return
    try:
        import httpx

        from api.ws import attach_live_monitor
    except Exception as exc:                           # web extra not installed
        log.warning("--live-ui: unavailable (%s); skipping live push", exc)
        yield
        return

    scan_id = str(getattr(controller, "scan_id", "") or "")
    client = httpx.AsyncClient(timeout=5.0)
    pusher = _Pusher(client, base, token, scan_id, domain, mode)
    await pusher.publish({"kind": "lifecycle", "scan_id": scan_id,
                          "event": "scan_started", "domain": domain, "mode": mode})
    drain_task = asyncio.create_task(pusher.drain(), name=f"live-push-{scan_id}")
    sampler = attach_live_monitor(controller, scan_id, pusher.publish)
    log.info("--live-ui: streaming to %s (scan %s)", base, scan_id)

    status = "complete"
    try:
        yield
    except asyncio.CancelledError:
        status = "cancelled"
        raise
    except Exception:
        status = "failed"
        raise
    finally:
        try:
            sampler.cancel()
        except Exception:
            pass
        # Emit the terminal frame and let the drain flush it, then tear down.
        await pusher.publish({"kind": "lifecycle", "scan_id": scan_id,
                              "event": f"scan_{status}"})
        try:
            await asyncio.wait_for(drain_task, timeout=5.0)
        except Exception:
            drain_task.cancel()
        try:
            await client.aclose()
        except Exception:
            pass
