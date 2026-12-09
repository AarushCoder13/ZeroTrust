# NEXUS (Native EXecution & Usage Supervisor)

Zero-trust, metadata-only AI execution and usage monitoring system built for Windows.

---

## Components

1. **Windows Desktop Monitor & Local Broker (`src/nexus/`, `dist\NEXUS.exe`)**
   - Native Windows Tkinter UI + draggable always-on-top floating mini-dashboard (double-click to focus main window).
   - Bundled loopback FastAPI/Uvicorn broker bound strictly to `127.0.0.1:8765`.
   - Persistent local storage in `%LOCALAPPDATA%\NEXUS` (`monitoring.sqlite3` in SQLite WAL mode, hash-chained `audit.jsonl`, `policy.yaml`, and Windows DPAPI-encrypted `.dpapi` credentials).
   - Integrations:
     - **Ollama adapter** (`http://127.0.0.1:11434/api/ps`, loaded-model metadata only).
     - **Opt-in coding agent hooks** for Claude Code, Codex, and OpenCode with automatic timestamped backups and clean NEXUS-only removal.
     - **External Database sync** (PostgreSQL / MySQL via SQLAlchemy with DPAPI-encrypted DSN).
     - **Zero-Trust `/api/v1/inspect` pipeline**: default-deny YAML policy engine, data classifier, taint guard, token meter, and hash-chained audit log.

2. **Local Web Dashboard (`NEXUS_3_IN_1\2_Website\Open_NEXUS_Website.html` & `http://127.0.0.1:8765/`)**
   - 5-tab ocean-cobalt web UI (`Overview`, `Agents`, `Threats`, `Taint Guard`, `Settings`) matching the desktop app.
   - Works standalone even when `NEXUS.exe` is offline and auto-syncs every 3 seconds when `NEXUS.exe` is running.

3. **Browser Extension (`extension/`, MV3 for Chromium/Brave & Firefox)**
   - Separate MV3 manifests for Chromium (`dist/chromium/`) and Firefox (`dist/firefox/`).
   - Automatic local PKCE pairing (`pair/start` -> `pair/approve` -> `pair/exchange`) with `127.0.0.1:8765` and URL-based AI platform detection (ChatGPT, Claude, Gemini, Perplexity, Grok, DeepSeek, Mistral, Qwen, Microsoft Copilot, GitHub Copilot, Cursor/Windsurf web).
   - DOM prompt observers remain disabled (`observationAvailable: false`, `verified: false`).

4. **Cloud Control Plane & Portal (`cloudflare/`, Optional)**
   - Cloudflare Worker (`/api/v1/*`, D1, `MonitorHub` Durable Object with first-frame WebSocket ticket auth, Email Sending) + Cloudflare Pages proxy.
   - Parity-tested TypeScript security engine verified against Python.

---

## Quick Start on Windows

### 1. Build `dist\NEXUS.exe` and the Browser Extension
```powershell
# Install Python dependencies
pip install -e ".[dev]"

# Build Windows desktop executable (dist\NEXUS.exe)
.\build-windows.ps1

# Build Chromium & Firefox MV3 extensions
cd extension
npm run build
cd ..

# Copy binaries into the 3-in-1 bundle (optional)
Copy-Item dist\NEXUS.exe NEXUS_3_IN_1\1_Software\NEXUS.exe -Force
Copy-Item -Recurse -Force extension\dist\chromium\* NEXUS_3_IN_1\3_Extension\
```

### 2. Run Everything
1. **Launch Software**: Run `dist\NEXUS.exe` (or `NEXUS_3_IN_1\1_Software\NEXUS.exe`).
2. **Load Extension (Brave / Chrome)**:
   - Open `brave://extensions`, enable **Developer mode**, click **Load unpacked**, and select `extension\dist\chromium` (or `NEXUS_3_IN_1\3_Extension`).
   - It pairs automatically with `http://127.0.0.1:8765`.
3. **Open Website**: Open `http://127.0.0.1:8765/` or `NEXUS_3_IN_1\2_Website\Open_NEXUS_Website.html`.

---

## Running Tests

```powershell
# Python unit & integration tests (security engine, broker, DPAPI, hooks, Tkinter UI)
$env:PYTHONPATH = "src"
python -m pytest -v

# Browser extension tests
cd extension
npm test

# Cloudflare Worker typecheck & Python-vs-TS parity tests
cd ..\cloudflare\worker
npm install
npm run typecheck
npm test

# Cloudflare Pages tests
cd ..\pages
npm test
```

---

## Security & Privacy Guarantees
- **Default-Deny**: Unknown agents, unknown tools, and policy violations fail closed.
- **Metadata-Only by Default**: Browser detection and coding-agent hooks never collect prompts, responses, passwords, or cookies.
- **No Manual Bearer Token Copying**: Uses short-lived PKCE `verifier` / `verifier_challenge` flows and SHA-256-hashed, scoped tokens.
- **Honest Telemetry**: Never fabricates demo counts, trust scores, or token usage; displays `Unavailable` when usage is not reported.
