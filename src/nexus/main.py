"""Entry point for NEXUS Desktop Monitor, Local Broker, and Hook Forwarder."""

from __future__ import annotations

import argparse
import sys
import threading
import tkinter as tk

import httpx
import uvicorn

from nexus.broker.app import create_app
from nexus.config import BROKER_BASE_URL, BROKER_HOST, BROKER_PORT, NexusPaths
from nexus.desktop.app import NexusDesktopApp
from nexus.integrations.hooks import handle_hook_event


def _check_broker_online() -> bool:
    try:
        with httpx.Client(timeout=0.5) as client:
            r = client.get(f"{BROKER_BASE_URL}/health")
            return r.status_code == 200
    except Exception:
        return False


def _run_uvicorn(paths: NexusPaths) -> None:
    app = create_app(paths)
    # In PyInstaller --windowed builds, sys.stdout/stderr may be None.
    log_config = None if sys.stdout is None else uvicorn.config.LOGGING_CONFIG
    config = uvicorn.Config(
        app,
        host=BROKER_HOST,
        port=BROKER_PORT,
        log_level="warning",
        log_config=log_config,
    )
    server = uvicorn.Server(config)
    server.run()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="NEXUS", description="NEXUS Native EXecution & Usage Supervisor")
    parser.add_argument("--hook-event", metavar="SOURCE", help="Ingest a coding-agent hook event from stdin")
    parser.add_argument("--broker-only", action="store_true", help="Run loopback FastAPI broker without GUI")
    args = parser.parse_args(argv)

    paths = NexusPaths.from_root()

    if args.hook_event:
        raw_stdin = sys.stdin.read() if sys.stdin and not sys.stdin.isatty() else "{}"
        handle_hook_event(args.hook_event, raw_stdin, paths=paths)
        return 0

    if args.broker_only:
        _run_uvicorn(paths)
        return 0

    from nexus.storage.sqlite_store import SQLiteStore
    SQLiteStore(paths.sqlite_path).close()

    broker_thread = threading.Thread(target=_run_uvicorn, args=(paths,), daemon=True, name="nexus-broker")
    broker_thread.start()

    root = tk.Tk()
    desktop = NexusDesktopApp(root, paths=paths, broker_online_fn=_check_broker_online)
    root.protocol("WM_DELETE_WINDOW", desktop.close)
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
