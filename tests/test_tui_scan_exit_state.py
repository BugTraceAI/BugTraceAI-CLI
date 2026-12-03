import asyncio
import json
import sys
from unittest.mock import Mock

import pytest

from bugtrace.core.ui.tui.app import BugTraceApp
from bugtrace.core.ui.tui.runtime import ScanProcess
from bugtrace.core.ui.tui.widgets.pipeline import PipelineStatus


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "event_state, exit_code, stop_requested, expected_state",
    [
        ("complete", 7, False, "failed"),
        ("complete", 0, False, "complete"),
        (None, 0, False, "failed"),
        (None, 7, False, "failed"),
        ("complete", 7, True, "stopped"),
        ("failed", 1, False, "failed"),
        ("stopped", 0, False, "stopped"),
    ],
    ids=[
        "conflicting-exit", "complete", "missing-event", "missing-event-nonzero",
        "user-stop", "failed", "stopped",
    ],
)
async def test_scan_exit_state(event_state, exit_code, stop_requested, expected_state):
    script = ["import sys", "sys.stdin.readline()"]
    if event_state is not None:
        event = json.dumps({"event": "finished", "state": event_state})
        script.append(f"print({event!r}, flush=True)")
    script.append(f"sys.exit({exit_code})")

    app = BugTraceApp()
    async with app.run_test():
        process = ScanProcess("unused", command=[sys.executable, "-u", "-c", "\n".join(script)])
        if stop_requested:
            await process.stop()
        app.scan_process = process
        app._log = Mock(wraps=app._log)
        pipeline = app.main_screen.query_one("#pipeline", PipelineStatus)
        pipeline.progress = 25

        await asyncio.wait_for(app.run_scan().wait(), timeout=5)

        assert process.process.returncode == exit_code
        assert app.scan_state == expected_state
        assert pipeline.progress == (100 if expected_state == "complete" else 25)
        if exit_code and expected_state == "failed":
            assert any(
                level == "ERROR" and f"exit {exit_code}" in message
                for level, message in (call.args for call in app._log.call_args_list)
            )


@pytest.mark.asyncio
async def test_tui_stops_running_subprocess(monkeypatch):
    script = """
import json
import sys

sys.stdin.readline()
print(json.dumps({"event": "state", "state": "running"}), flush=True)
print("READY", flush=True)
if json.loads(sys.stdin.readline()) != {"command": "stop"}:
    sys.exit(2)
print(json.dumps({"event": "finished", "state": "complete"}), flush=True)
sys.exit(7)
"""
    app = BugTraceApp()
    ready = asyncio.Event()
    log = app._log

    def observe_log(level, message):
        log(level, message)
        if message == "READY":
            ready.set()

    monkeypatch.setattr(app, "_log", observe_log)
    async with app.run_test():
        process = ScanProcess("unused", command=[sys.executable, "-u", "-c", script])
        app.scan_process = process
        worker = app.run_scan()

        await asyncio.wait_for(ready.wait(), timeout=5)
        child = process.process
        assert child is not None
        assert child.returncode is None
        assert app.scan_state == "running"

        await asyncio.wait_for(app.action_stop_scan(), timeout=5)
        await asyncio.wait_for(worker.wait(), timeout=5)

        assert process.stop_requested
        assert app.scan_state == "stopped"
        assert child.returncode == 7
        assert await asyncio.wait_for(child.wait(), timeout=5) == 7
