"""CLI --live-ui → server ingest relay (api/scans.py::ScanManager.ingest_external).

Frames pushed by an out-of-process CLI scan must register the scan, relay to the
hub (so the Live Monitor shows it), and settle counters/status — without ever
running a scan here.
"""

from __future__ import annotations


class _FakeHub:
    def __init__(self):
        self.frames = []

    async def publish(self, frame):
        self.frames.append(frame)


def _mgr(hub):
    from api.scans import ScanManager
    # Injecting a controller_factory keeps this in-process (no real scans launched).
    return ScanManager(db_url=None, controller_factory=lambda cfg, scope: None, hub=hub)


async def test_ingest_registers_relays_and_counts():
    hub = _FakeHub()
    mgr = _mgr(hub)
    frames = [
        {"kind": "event", "scan_id": "abc", "type": "SUBDOMAIN"},
        {"kind": "event", "scan_id": "abc", "type": "URL"},
    ]
    entry = await mgr.ingest_external("abc", "example.com", "pentest", frames)
    assert entry.external is True
    assert entry.domain == "example.com"
    assert entry.mode == "pentest"
    assert entry.status == "running"
    assert entry.event_count == 2
    assert len(hub.frames) == 2          # relayed to the Live Monitor
    assert mgr.get("abc") is entry
    assert mgr.active_count == 1


async def test_ingest_terminal_frame_settles_status():
    hub = _FakeHub()
    mgr = _mgr(hub)
    await mgr.ingest_external("x", "e.com", "osint",
                              [{"kind": "lifecycle", "scan_id": "x", "event": "scan_started"}])
    await mgr.ingest_external("x", "e.com", "osint", [
        {"kind": "event", "scan_id": "x", "type": "URL"},
        {"kind": "lifecycle", "scan_id": "x", "event": "scan_complete"},
    ])
    e = mgr.get("x")
    assert e.status == "complete"
    assert e.completed_at is not None
    assert e.event_count == 1
    assert mgr.active_count == 0


async def test_ingest_tolerates_no_hub():
    mgr = _mgr(None)   # hub=None must not raise
    entry = await mgr.ingest_external("y", "e.com", "recon",
                                      [{"kind": "event", "scan_id": "y", "type": "IP"}])
    assert entry.event_count == 1
    assert entry.status == "running"
