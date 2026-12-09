"""Loopback-only FastAPI broker (127.0.0.1:8765) for NEXUS."""

from __future__ import annotations

import html
import time
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from nexus import __version__
from nexus.config import BROKER_HOST, BROKER_PORT, NexusPaths
from nexus.security.audit import AuditLog
from nexus.security.classifier import DataClassifier
from nexus.security.policy import PolicyEngine
from nexus.security.taint_guard import TaintGuard
from nexus.security.token_meter import TokenMeter
from nexus.security.trust import TrustEvaluator
from nexus.storage.sqlite_store import SQLiteStore

_FORBIDDEN_BROWSER_KEYS = frozenset(
    {"prompt", "response", "messages", "cookies", "cookie", "password", "secret", "authorization", "api_key"}
)


class PairStartRequest(BaseModel):
    device_name: str = Field(min_length=1, max_length=120)
    device_type: str = Field(pattern="^(browser|desktop)$")
    verifier_challenge: str = Field(min_length=32, max_length=128)


class PairExchangeRequest(BaseModel):
    pairing_id: str = Field(min_length=5, max_length=128)
    verifier: str = Field(min_length=16, max_length=256)


class BrowserEventRequest(BaseModel):
    platform: str = Field(min_length=1, max_length=80)
    origin: str = Field(min_length=1, max_length=255)
    event_type: str = Field(min_length=1, max_length=80)
    capability_mode: str = Field(default="platform_detection", pattern="^(platform_detection|metadata_observation)$")
    metadata: dict[str, Any] = Field(default_factory=dict)


class AgentRegisterRequest(BaseModel):
    agent_id: str = Field(min_length=1, max_length=100, pattern="^[a-zA-Z0-9._-]+$")
    name: str = Field(min_length=1, max_length=120)


class InspectRequest(BaseModel):
    tool_name: str = Field(min_length=1, max_length=120)
    sink: str = Field(default="tool_call", min_length=1, max_length=80)
    payload_text: str = Field(default="", max_length=100_000)
    taints: list[str] = Field(default_factory=list)
    model: str | None = Field(default=None, max_length=120)
    prompt_tokens: int | None = Field(default=None, ge=0)
    completion_tokens: int | None = Field(default=None, ge=0)


class HookIngestRequest(BaseModel):
    source: str = Field(min_length=1, max_length=60)
    event_name: str = Field(min_length=1, max_length=80)
    tool_name: str | None = Field(default=None, max_length=120)
    session_id: str | None = Field(default=None, max_length=120)
    metadata: dict[str, Any] = Field(default_factory=dict)


class DatabaseDsnRequest(BaseModel):
    dsn: str = Field(min_length=8, max_length=512)


class BrokerContext:
    """Shared runtime state for the local NEXUS broker."""

    def __init__(self, paths: NexusPaths) -> None:
        from nexus.storage.external_db import ExternalDatabaseManager

        self.paths = paths
        self.started_at = time.monotonic()
        self.store = SQLiteStore(paths.sqlite_path)
        self.audit = AuditLog(paths.audit_path)
        self.policy = PolicyEngine.from_yaml_file(paths.policy_path)
        self.classifier = DataClassifier()
        self.taint_guard = TaintGuard()
        self.token_meter = TokenMeter()
        self.trust = TrustEvaluator()
        self.external_db = ExternalDatabaseManager(paths.credentials_dir / "external_db.dpapi")

    def reload_policy(self) -> None:
        self.policy = PolicyEngine.from_yaml_file(self.paths.policy_path)


def _extract_bearer(authorization: str | None) -> str:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing bearer token")
    return authorization.split(" ", 1)[1].strip()


def _render_dashboard_html(ctx: BrokerContext) -> str:
    pending = ctx.store.list_pending_pairings()
    devices = ctx.store.list_devices()
    agents = ctx.store.list_agents()
    events = ctx.store.list_events(limit=20)
    ollama = ctx.store.list_ollama_models()
    token_summary = ctx.store.get_token_usage_summary()
    audit_res = ctx.audit.verify()

    pending_rows = ""
    for p in pending:
        pid = html.escape(p["pairing_id"])
        pending_rows += (
            f"<li><strong>{html.escape(p['device_name'])}</strong> ({html.escape(p['device_type'])} · "
            f"scope: <code>{html.escape(p['scope'])}</code>) "
            f"<button onclick=\"pairAction('{pid}','approve')\">Approve</button> "
            f"<button onclick=\"pairAction('{pid}','deny')\">Deny</button></li>"
        )
    if not pending_rows:
        pending_rows = "<li>No pending pairing requests.</li>"

    device_rows = "".join(
        f"<li>{html.escape(d['device_name'])} ({html.escape(d['device_type'])}) — "
        f"<code>{html.escape(d['scope'])}</code> — "
        f"{'Revoked' if d['revoked_at'] else 'Active'}</li>"
        for d in devices
    ) or "<li>No paired devices.</li>"

    agent_cards = "".join(
        f"<div class='card'><strong>{html.escape(a['name'])}</strong><br>"
        f"ID: <code>{html.escape(a['agent_id'])}</code> · Status: {html.escape(a['status'])}</div>"
        for a in agents
    ) or "<div class='card'>No registered SDK agents.</div>"

    ollama_cards = "".join(
        f"<div class='card'><strong>{html.escape(m['model_name'])}</strong><br>"
        f"Params: {html.escape(str(m['parameter_size'] or 'Unknown'))} · "
        f"Quant: {html.escape(str(m['quantization_level'] or 'Unknown'))}</div>"
        for m in ollama
    ) or "<div class='card'>No active Ollama models detected.</div>"

    token_rows = "".join(
        f"<li>{html.escape(t['agent_id'])} / {html.escape(t['model'])}: {t['total_tokens']} tokens</li>"
        for t in token_summary
    ) or "<li>Unavailable (no integrated agent has reported token usage yet).</li>"

    event_rows = "".join(
        f"<li><code>{html.escape(e['timestamp'])}</code> [{html.escape(e['capability_mode'])}] "
        f"<strong>{html.escape(e['subject'])}</strong> — {html.escape(e['category'])} ({html.escape(e['severity'])})</li>"
        for e in events
    ) or "<li>No events recorded yet.</li>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>NEXUS Local Monitor (127.0.0.1:8765)</title>
<style>
  body {{ font-family: Segoe UI, system-ui, sans-serif; background: #1478c4; color: #f8fafc; margin: 24px; }}
  h1 {{ color: #ffffff; margin-bottom: 6px; }}
  h2, h3 {{ color: #38bdf8; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(290px, 1fr)); gap: 16px; }}
  .panel {{ background: #093158; border: 1px solid #1b5b90; border-radius: 16px; padding: 18px; }}
  .card {{ background: #06223e; border: 1px solid #1b5b90; border-radius: 12px; padding: 12px; margin-bottom: 10px; }}
  .badge {{ display: inline-block; padding: 4px 10px; border-radius: 999px; font-size: 12px; font-weight: 600; background: #093158; border: 1px solid #1b5b90; color: #93c5fd; margin-right: 6px; }}
  button {{ background: linear-gradient(135deg, #5b21b6, #9333ea); color: #fff; border: none; border-radius: 999px; padding: 5px 12px; font-weight: 700; cursor: pointer; }}
  button:hover {{ opacity: 0.9; }}
  code {{ color: #a5f3fc; }}
</style>
</head>
<body>
  <h1>NEXUS Local Monitor</h1>
  <p>
    <span class="badge">Bind: {BROKER_HOST}:{BROKER_PORT}</span>
    <span class="badge">Policy: Default-Deny ({len(ctx.policy.document.agents)} agents)</span>
    <span class="badge">Audit Chain: {'Valid' if audit_res.valid else 'INVALID'} ({audit_res.count} entries)</span>
    <span class="badge">Live Sync: 4s</span>
  </p>
  <p style="color:#e2e8f0;font-size:13px;">
    Capability honesty: Browser extension provides <strong>platform detection</strong> &amp; opt-in <strong>metadata observation</strong> only.
    <strong>Content inspection</strong> &amp; <strong>enforcement</strong> apply only to explicitly integrated SDK agents via <code>/api/v1/inspect</code>.
  </p>
  <div class="grid">
    <div class="panel">
      <h2>Pending Browser / Device Pairings</h2>
      <ul>{pending_rows}</ul>
      <h3>Paired Devices</h3>
      <ul>{device_rows}</ul>
    </div>
    <div class="panel">
      <h2>Registered Agents (Cards)</h2>
      {agent_cards}
      <h2>Ollama Loaded Models (Cards)</h2>
      {ollama_cards}
    </div>
    <div class="panel">
      <h2>Token Meter</h2>
      <ul>{token_rows}</ul>
      <h2>Recent Metadata Events</h2>
      <ul>{event_rows}</ul>
    </div>
  </div>
  <script>
    async function pairAction(id, action) {{
      const res = await fetch('/api/v1/pair/' + action + '/' + encodeURIComponent(id), {{ method: 'POST' }});
      if (res.ok) location.reload();
      else alert('Failed: ' + res.status);
    }}
    setInterval(() => {{ if (!document.hidden) location.reload(); }}, 4000);
  </script>
</body>
</html>"""


def create_app(paths: NexusPaths | None = None) -> FastAPI:
    """Create the loopback-only NEXUS FastAPI application."""
    resolved_paths = paths or NexusPaths.from_root()
    ctx = BrokerContext(resolved_paths)

    app = FastAPI(title="NEXUS Local Broker", version=__version__)
    app.state.ctx = ctx

    # Allow browser extension, local dashboard, and file:// origins on loopback
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["null"],
        allow_origin_regex=r"^(http://127\.0\.0\.1(:[0-9]+)?|chrome-extension://.*|moz-extension://.*)$",
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type"],
    )

    def require_browser_device(authorization: str | None = Header(default=None)) -> dict[str, Any]:
        token = _extract_bearer(authorization)
        dev = ctx.store.verify_device_token(token)
        if not dev:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or revoked device token")
        if dev["scope"] != "browser:ingest":
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient device scope")
        return dev

    def require_any_device(authorization: str | None = Header(default=None)) -> dict[str, Any]:
        token = _extract_bearer(authorization)
        dev = ctx.store.verify_device_token(token)
        if not dev:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or revoked device token")
        return dev

    def require_agent(authorization: str | None = Header(default=None)) -> dict[str, Any]:
        token = _extract_bearer(authorization)
        agent = ctx.store.verify_agent_token(token)
        if not agent:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or revoked agent token")
        return agent

    def require_loopback(request: Request) -> None:
        client_host = request.client.host if request.client else ""
        if client_host not in ("127.0.0.1", "::1", "testclient", "localhost"):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Localhost only")

    @app.get("/health")
    def health() -> dict[str, Any]:
        audit_res = ctx.audit.verify()
        return {
            "status": "ok",
            "version": __version__,
            "bind": f"{BROKER_HOST}:{BROKER_PORT}",
            "uptime_seconds": round(time.monotonic() - ctx.started_at, 2),
            "sqlite_journal_mode": ctx.store.get_journal_mode(),
            "audit_valid": audit_res.valid,
            "audit_entries": audit_res.count,
        }

    @app.get("/", response_class=HTMLResponse)
    def dashboard() -> str:
        dash_file = Path(__file__).resolve().parent / "dashboard.html"
        if dash_file.exists():
            return dash_file.read_text(encoding="utf-8")
        return _render_dashboard_html(ctx)

    # --- PKCE-style Pairing ---

    @app.post("/api/v1/pair/start")
    def pair_start(req: PairStartRequest) -> dict[str, Any]:
        p = ctx.store.start_pairing(req.device_name, req.device_type, req.verifier_challenge)
        ctx.audit.append("pair.start", req.device_name, {"pairing_id": p["pairing_id"], "type": req.device_type})
        return {
            "pairing_id": p["pairing_id"],
            "status": p["status"],
            "expires_at": p["expires_at"],
            "approval_url": f"http://{BROKER_HOST}:{BROKER_PORT}/",
        }

    @app.get("/api/v1/pair/status/{pairing_id}")
    def pair_status(pairing_id: str) -> dict[str, Any]:
        p = ctx.store.get_pairing(pairing_id)
        if not p:
            raise HTTPException(status_code=404, detail="Pairing not found")
        return {
            "pairing_id": p["pairing_id"],
            "status": p["status"],
            "expires_at": p["expires_at"],
        }

    @app.post("/api/v1/pair/approve/{pairing_id}", dependencies=[Depends(require_loopback)])
    def pair_approve(pairing_id: str) -> dict[str, Any]:
        p = ctx.store.set_pairing_decision(pairing_id, approved=True)
        if not p:
            raise HTTPException(status_code=404, detail="Pending pairing not found")
        ctx.audit.append("pair.approve", "local_user", {"pairing_id": pairing_id})
        return {"pairing_id": pairing_id, "status": p["status"]}

    @app.post("/api/v1/pair/deny/{pairing_id}", dependencies=[Depends(require_loopback)])
    def pair_deny(pairing_id: str) -> dict[str, Any]:
        p = ctx.store.set_pairing_decision(pairing_id, approved=False)
        if not p:
            raise HTTPException(status_code=404, detail="Pending pairing not found")
        ctx.audit.append("pair.deny", "local_user", {"pairing_id": pairing_id})
        return {"pairing_id": pairing_id, "status": p["status"]}

    @app.post("/api/v1/pair/exchange")
    def pair_exchange(req: PairExchangeRequest) -> dict[str, Any]:
        res = ctx.store.exchange_pairing(req.pairing_id, req.verifier)
        if not res:
            raise HTTPException(status_code=403, detail="Pairing not approved, expired, or invalid verifier")
        ctx.audit.append("pair.exchange", res["device_id"], {"scope": res["scope"]})
        return res

    # --- Scoped Browser & Device Routes ---

    @app.get("/api/v1/device/me")
    def device_me(device: dict[str, Any] = Depends(require_any_device)) -> dict[str, Any]:
        return device

    @app.post("/api/v1/events/browser")
    def ingest_browser_event(
        req: BrowserEventRequest,
        device: dict[str, Any] = Depends(require_browser_device),
    ) -> dict[str, Any]:
        lower_keys = {k.lower() for k in req.metadata.keys()}
        forbidden = lower_keys & _FORBIDDEN_BROWSER_KEYS
        if forbidden:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Metadata-only policy violation: forbidden keys {sorted(forbidden)}",
            )
        event_id = ctx.store.record_event(
            source=f"browser:{device['device_id']}",
            category=req.event_type,
            subject=req.platform,
            capability_mode=req.capability_mode,
            severity="info",
            metadata={"origin": req.origin, **req.metadata},
        )
        ctx.audit.append(
            "browser.event",
            device["device_id"],
            {"platform": req.platform, "event_type": req.event_type, "capability_mode": req.capability_mode},
        )
        return {"accepted": True, "event_id": event_id}

    # --- Local Agent Registration & /inspect Pipeline ---

    @app.post("/api/v1/agents/register", dependencies=[Depends(require_loopback)])
    def register_agent(req: AgentRegisterRequest) -> dict[str, Any]:
        token = ctx.store.register_agent(req.agent_id, req.name)
        ctx.audit.append("agent.register", "local_user", {"agent_id": req.agent_id})
        return {"agent_id": req.agent_id, "name": req.name, "token": token}

    @app.post("/api/v1/agents/{agent_id}/revoke", dependencies=[Depends(require_loopback)])
    def revoke_agent(agent_id: str) -> dict[str, Any]:
        ok = ctx.store.revoke_agent(agent_id)
        if not ok:
            raise HTTPException(status_code=404, detail="Active agent not found")
        ctx.audit.append("agent.revoke", "local_user", {"agent_id": agent_id})
        return {"revoked": True, "agent_id": agent_id}

    @app.post("/api/v1/inspect")
    def inspect_execution(
        req: InspectRequest,
        agent: dict[str, Any] = Depends(require_agent),
    ) -> dict[str, Any]:
        agent_id = agent["agent_id"]
        ctx.reload_policy()

        clf = ctx.classifier.classify(req.payload_text)
        policy_decision = ctx.policy.evaluate(agent_id, req.tool_name, clf.level.value)

        combined_taints = list(req.taints) + list(clf.suggested_taints)
        taint_decision = ctx.taint_guard.evaluate(combined_taints, req.sink)

        agent_policy = ctx.policy.document.agents.get(agent_id)
        budget = agent_policy.token_budget if agent_policy else None
        token_status = ctx.token_meter.record_usage(
            agent_id,
            req.prompt_tokens,
            req.completion_tokens,
            budget=budget,
        )
        if req.prompt_tokens is not None or req.completion_tokens is not None:
            ctx.store.record_token_usage(
                agent_id=agent_id,
                model=req.model or "unspecified",
                prompt_tokens=req.prompt_tokens or 0,
                completion_tokens=req.completion_tokens or 0,
            )

        audit_res = ctx.audit.verify()
        allowed = policy_decision.allowed and taint_decision.allowed and (token_status.within_budget is not False)
        trust = ctx.trust.evaluate(
            agent_registered=True,
            policy_allowed=policy_decision.allowed,
            audit_chain_valid=audit_res.valid,
            taint_allowed=taint_decision.allowed,
            token_within_budget=token_status.within_budget,
        )

        severity = "info" if allowed else "high"
        ctx.store.record_event(
            source=f"sdk:{agent_id}",
            category="inspect",
            subject=req.tool_name,
            capability_mode="enforcement",
            severity=severity,
            metadata={
                "allowed": allowed,
                "classification": clf.level.value,
                "policy_reason": policy_decision.reason,
                "taint_blocked": list(taint_decision.blocked_reasons),
                "trust_posture": trust.posture,
            },
        )
        entry = ctx.audit.append(
            "agent.inspect",
            agent_id,
            {
                "tool_name": req.tool_name,
                "sink": req.sink,
                "allowed": allowed,
                "classification": clf.level.value,
                "findings_count": len(clf.findings),
                "policy_reason": policy_decision.reason,
                "taint_blocked": list(taint_decision.blocked_reasons),
            },
        )

        return {
            "allowed": allowed,
            "decision": {
                "policy_allowed": policy_decision.allowed,
                "policy_reason": policy_decision.reason,
                "taint_allowed": taint_decision.allowed,
                "taint_blocked_reasons": list(taint_decision.blocked_reasons),
            },
            "classification": {
                "level": clf.level.value,
                "findings": [{"type": f.finding_type, "level": f.level.value, "count": f.count} for f in clf.findings],
            },
            "token_status": {
                "status": token_status.status,
                "total_tokens": token_status.total_tokens,
                "budget": token_status.budget,
                "within_budget": token_status.within_budget,
            },
            "trust": {
                "posture": trust.posture,
                "score": trust.score,
                "factors": list(trust.factors),
            },
            "audit_hash": entry.entry_hash,
        }

    @app.post("/api/v1/hooks/ingest", dependencies=[Depends(require_loopback)])
    def ingest_hook_event(req: HookIngestRequest) -> dict[str, Any]:
        event_id = ctx.store.record_event(
            source=f"hook:{req.source}",
            category=req.event_name,
            subject=req.tool_name or req.source,
            capability_mode="metadata_observation",
            severity="info",
            metadata={"session_id": req.session_id, **req.metadata},
        )
        ctx.audit.append(
            "hook.event",
            req.source,
            {"event_name": req.event_name, "tool_name": req.tool_name, "session_id": req.session_id},
        )
        return {"accepted": True, "event_id": event_id}

    @app.get("/api/v1/database/status", dependencies=[Depends(require_loopback)])
    def database_status() -> dict[str, Any]:
        return ctx.external_db.get_status()

    @app.post("/api/v1/database/test", dependencies=[Depends(require_loopback)])
    def database_test(req: DatabaseDsnRequest) -> dict[str, Any]:
        res = ctx.external_db.test_connection(req.dsn)
        return {"ok": res.ok, "dialect": res.dialect, "server_version": res.server_version, "error": res.error}

    @app.post("/api/v1/database/configure", dependencies=[Depends(require_loopback)])
    def database_configure(req: DatabaseDsnRequest) -> dict[str, Any]:
        try:
            res = ctx.external_db.configure(req.dsn)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        if not res.ok:
            raise HTTPException(status_code=400, detail=res.error or "Database connection failed")
        sync_res = ctx.external_db.sync_from_sqlite(ctx.store)
        ctx.audit.append("database.configure", "local_user", {"dialect": res.dialect})
        return {"ok": True, "dialect": res.dialect, "sync": sync_res, "status": ctx.external_db.get_status()}

    @app.post("/api/v1/database/sync", dependencies=[Depends(require_loopback)])
    def database_sync() -> dict[str, Any]:
        res = ctx.external_db.sync_from_sqlite(ctx.store)
        if not res.get("synced"):
            raise HTTPException(status_code=400, detail=res.get("error") or res.get("reason") or "Sync failed")
        return res

    @app.post("/api/v1/database/disable", dependencies=[Depends(require_loopback)])
    def database_disable() -> dict[str, Any]:
        ctx.external_db.disable()
        ctx.audit.append("database.disable", "local_user", {})
        return {"disabled": True}

    @app.get("/api/v1/status", dependencies=[Depends(require_loopback)])
    def local_status() -> dict[str, Any]:
        audit_res = ctx.audit.verify()
        return {
            "version": __version__,
            "bind": f"{BROKER_HOST}:{BROKER_PORT}",
            "agents": ctx.store.list_agents(),
            "devices": ctx.store.list_devices(),
            "pending_pairings": ctx.store.list_pending_pairings(),
            "ollama_models": ctx.store.list_ollama_models(),
            "token_usage": ctx.store.get_token_usage_summary(),
            "events": ctx.store.list_events(limit=50),
            "audit": {"valid": audit_res.valid, "count": audit_res.count, "last_hash": audit_res.last_hash},
            "policy_agent_count": len(ctx.policy.document.agents),
            "external_db": ctx.external_db.get_status(),
        }

    return app
