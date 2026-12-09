import { MonitorHub } from "./hub";
import { DataClassifier } from "./security/classifier";
import { normalizePolicyDocument, PolicyEngine } from "./security/policy";
import { TaintGuard } from "./security/taint-guard";
import { TokenMeter } from "./security/token-meter";
import { TrustEvaluator } from "./security/trust";
import { computeEntryHash, GENESIS_HASH, sha256Hex } from "./security/audit";

export { MonitorHub };

export interface EmailSender {
  send(message: { from: string; to: string; subject: string; text: string }): Promise<void>;
}

export interface Env {
  DB: D1Database;
  MONITOR_HUB: DurableObjectNamespace;
  EMAIL?: EmailSender;
  INTERNAL_SECRET?: string;
  AUDIT_SIGNING_KEY?: string;
  EMAIL_FROM?: string;
}

const FORBIDDEN_BROWSER_KEYS = new Set([
  "prompt",
  "response",
  "messages",
  "cookies",
  "cookie",
  "password",
  "secret",
  "authorization",
  "api_key",
]);

function randomHex(bytes = 24): string {
  const arr = new Uint8Array(bytes);
  crypto.getRandomValues(arr);
  return Array.from(arr, (b) => b.toString(16).padStart(2, "0")).join("");
}

async function hashPassword(password: string, saltHex?: string): Promise<string> {
  const salt = saltHex ?? randomHex(16);
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt: new TextEncoder().encode(salt), iterations: 100_000, hash: "SHA-256" },
    key,
    256,
  );
  const hashHex = Array.from(new Uint8Array(bits), (b) => b.toString(16).padStart(2, "0")).join("");
  return `pbkdf2$${salt}$${hashHex}`;
}

async function verifyPassword(password: string, stored: string): Promise<boolean> {
  const parts = stored.split("$");
  if (parts.length !== 3 || parts[0] !== "pbkdf2") return false;
  const recomputed = await hashPassword(password, parts[1]);
  return recomputed === stored;
}

function getBearer(req: Request): string | null {
  const auth = req.headers.get("Authorization");
  if (!auth || !auth.toLowerCase().startsWith("bearer ")) return null;
  return auth.slice(7).trim();
}

async function requireSession(req: Request, env: Env, requireCsrf: boolean): Promise<{ user_id: string; session_id: string; csrf_token: string } | Response> {
  const token = getBearer(req);
  if (!token) return Response.json({ error: "Missing session token" }, { status: 401 });
  const tokenHash = await sha256Hex(token);
  const row = await env.DB.prepare(
    "SELECT session_id, user_id, csrf_token, expires_at FROM sessions WHERE token_hash = ?",
  )
    .bind(tokenHash)
    .first<{ session_id: string; user_id: string; csrf_token: string; expires_at: string }>();

  if (!row || new Date(row.expires_at).getTime() < Date.now()) {
    return Response.json({ error: "Invalid or expired session" }, { status: 401 });
  }
  if (requireCsrf) {
    const csrf = req.headers.get("X-CSRF-Token");
    if (!csrf || csrf !== row.csrf_token) {
      return Response.json({ error: "Invalid CSRF token" }, { status: 403 });
    }
  }
  return row;
}

async function requireDevice(req: Request, env: Env, allowedScopes?: string[]): Promise<{ device_id: string; user_id: string; scope: string } | Response> {
  const token = getBearer(req);
  if (!token) return Response.json({ error: "Missing device token" }, { status: 401 });
  const tokenHash = await sha256Hex(token);
  const row = await env.DB.prepare(
    "SELECT device_id, user_id, scope FROM devices WHERE token_hash = ? AND revoked_at IS NULL",
  )
    .bind(tokenHash)
    .first<{ device_id: string; user_id: string; scope: string }>();

  if (!row) return Response.json({ error: "Invalid or revoked device token" }, { status: 401 });
  if (allowedScopes && !allowedScopes.includes(row.scope)) {
    return Response.json({ error: "Insufficient device scope" }, { status: 403 });
  }
  return row;
}

async function appendAudit(env: Env, userId: string, eventType: string, actor: string, metadata: Record<string, unknown>): Promise<string> {
  const last = await env.DB.prepare(
    "SELECT seq, entry_hash FROM audit_log WHERE user_id = ? ORDER BY seq DESC LIMIT 1",
  )
    .bind(userId)
    .first<{ seq: number; entry_hash: string }>();
  const seq = (last?.seq ?? 0) + 1;
  const prevHash = last?.entry_hash ?? GENESIS_HASH;
  const timestamp = new Date().toISOString();
  const entryHash = await computeEntryHash({
    seq,
    timestamp,
    event_type: eventType,
    actor,
    metadata,
    prev_hash: prevHash,
  });

  await env.DB.prepare(
    "INSERT INTO audit_log (seq, user_id, timestamp, event_type, actor, metadata_json, prev_hash, entry_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
  )
    .bind(seq, userId, timestamp, eventType, actor, JSON.stringify(metadata), prevHash, entryHash)
    .run();

  return entryHash;
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;

    if (method === "GET" && path === "/api/v1/health") {
      return Response.json({ status: "ok", surface: "nexus-cloud-worker" });
    }

    // --- Auth (Fail-closed when EMAIL unavailable) ---
    if (method === "POST" && path === "/api/v1/auth/register") {
      if (!env.EMAIL) {
        return Response.json({ error: "Email sending unavailable; registration fail-closed" }, { status: 503 });
      }
      const body = (await request.json()) as { email?: string; password?: string };
      if (!body.email || !body.password || body.password.length < 10) {
        return Response.json({ error: "Valid email and password (min 10 chars) required" }, { status: 400 });
      }
      const email = body.email.trim().toLowerCase();
      const userId = `usr_${randomHex(12)}`;
      const pwHash = await hashPassword(body.password);
      const now = new Date().toISOString();

      try {
        await env.DB.prepare("INSERT INTO users (user_id, email, password_hash, email_verified, created_at) VALUES (?, ?, ?, 0, ?)")
          .bind(userId, email, pwHash, now)
          .run();
      } catch {
        return Response.json({ error: "Email already registered" }, { status: 409 });
      }

      const verifyToken = randomHex(24);
      const verifyHash = await sha256Hex(verifyToken);
      const expires = new Date(Date.now() + 3600_000).toISOString();
      await env.DB.prepare("INSERT INTO email_verifications (token_hash, user_id, expires_at) VALUES (?, ?, ?)")
        .bind(verifyHash, userId, expires)
        .run();

      await env.EMAIL.send({
        from: env.EMAIL_FROM ?? "noreply@nexus.local",
        to: email,
        subject: "Verify your NEXUS account",
        text: `Verification token: ${verifyToken}`,
      });

      return Response.json({ registered: true, verification_required: true }, { status: 201 });
    }

    if (method === "POST" && path === "/api/v1/auth/verify-email") {
      const body = (await request.json()) as { token?: string };
      if (!body.token) return Response.json({ error: "Missing token" }, { status: 400 });
      const tHash = await sha256Hex(body.token);
      const row = await env.DB.prepare("SELECT user_id, expires_at, used_at FROM email_verifications WHERE token_hash = ?")
        .bind(tHash)
        .first<{ user_id: string; expires_at: string; used_at: string | null }>();
      if (!row || row.used_at || new Date(row.expires_at).getTime() < Date.now()) {
        return Response.json({ error: "Invalid or expired verification token" }, { status: 400 });
      }
      await env.DB.prepare("UPDATE email_verifications SET used_at = ? WHERE token_hash = ?")
        .bind(new Date().toISOString(), tHash)
        .run();
      await env.DB.prepare("UPDATE users SET email_verified = 1 WHERE user_id = ?").bind(row.user_id).run();
      return Response.json({ verified: true });
    }

    if (method === "POST" && path === "/api/v1/auth/login") {
      const body = (await request.json()) as { email?: string; password?: string };
      if (!body.email || !body.password) return Response.json({ error: "Missing credentials" }, { status: 400 });
      const user = await env.DB.prepare("SELECT user_id, password_hash, email_verified FROM users WHERE email = ?")
        .bind(body.email.trim().toLowerCase())
        .first<{ user_id: string; password_hash: string; email_verified: number }>();

      if (!user || !(await verifyPassword(body.password, user.password_hash))) {
        return Response.json({ error: "Invalid credentials" }, { status: 401 });
      }
      if (user.email_verified !== 1) {
        return Response.json({ error: "Email not verified" }, { status: 403 });
      }

      const sessionToken = `nxs_${randomHex(24)}`;
      const tokenHash = await sha256Hex(sessionToken);
      const csrfToken = randomHex(16);
      const sessionId = `ses_${randomHex(12)}`;
      const now = new Date().toISOString();
      const expires = new Date(Date.now() + 86_400_000).toISOString();
      await env.DB.prepare(
        "INSERT INTO sessions (session_id, user_id, token_hash, csrf_token, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?)",
      )
        .bind(sessionId, user.user_id, tokenHash, csrfToken, expires, now)
        .run();

      return Response.json({ token: sessionToken, csrf_token: csrfToken, user_id: user.user_id });
    }

    if (method === "POST" && path === "/api/v1/auth/password-reset/request") {
      if (!env.EMAIL) {
        return Response.json({ error: "Email sending unavailable" }, { status: 503 });
      }
      const body = (await request.json()) as { email?: string };
      if (!body.email) return Response.json({ error: "Missing email" }, { status: 400 });
      const user = await env.DB.prepare("SELECT user_id FROM users WHERE email = ?")
        .bind(body.email.trim().toLowerCase())
        .first<{ user_id: string }>();
      if (user) {
        const resetToken = randomHex(24);
        const tHash = await sha256Hex(resetToken);
        await env.DB.prepare("INSERT INTO password_resets (token_hash, user_id, expires_at) VALUES (?, ?, ?)")
          .bind(tHash, user.user_id, new Date(Date.now() + 1800_000).toISOString())
          .run();
        await env.EMAIL.send({
          from: env.EMAIL_FROM ?? "noreply@nexus.local",
          to: body.email.trim().toLowerCase(),
          subject: "NEXUS Password Reset",
          text: `Reset token: ${resetToken}`,
        });
      }
      return Response.json({ requested: true });
    }

    if (method === "POST" && path === "/api/v1/auth/password-reset/confirm") {
      const body = (await request.json()) as { token?: string; new_password?: string };
      if (!body.token || !body.new_password || body.new_password.length < 10) {
        return Response.json({ error: "Valid token and password (min 10 chars) required" }, { status: 400 });
      }
      const tHash = await sha256Hex(body.token);
      const row = await env.DB.prepare("SELECT user_id, expires_at, used_at FROM password_resets WHERE token_hash = ?")
        .bind(tHash)
        .first<{ user_id: string; expires_at: string; used_at: string | null }>();
      if (!row || row.used_at || new Date(row.expires_at).getTime() < Date.now()) {
        return Response.json({ error: "Invalid or expired reset token" }, { status: 400 });
      }
      const newHash = await hashPassword(body.new_password);
      await env.DB.prepare("UPDATE password_resets SET used_at = ? WHERE token_hash = ?")
        .bind(new Date().toISOString(), tHash)
        .run();
      await env.DB.prepare("UPDATE users SET password_hash = ? WHERE user_id = ?").bind(newHash, row.user_id).run();
      return Response.json({ reset: true });
    }

    // --- Account Export & Deletion ---
    if (method === "GET" && path === "/api/v1/account/export") {
      const ses = await requireSession(request, env, false);
      if (ses instanceof Response) return ses;
      const user = await env.DB.prepare("SELECT user_id, email, created_at FROM users WHERE user_id = ?").bind(ses.user_id).first();
      const devices = await env.DB.prepare("SELECT device_id, device_name, device_type, scope, created_at, revoked_at FROM devices WHERE user_id = ?").bind(ses.user_id).all();
      const agents = await env.DB.prepare("SELECT agent_id, name, status, created_at, revoked_at FROM agents WHERE user_id = ?").bind(ses.user_id).all();
      const policy = await env.DB.prepare("SELECT revision, policy_json, updated_at FROM policies WHERE user_id = ?").bind(ses.user_id).first();
      return Response.json({ user, devices: devices.results, agents: agents.results, policy });
    }

    if (method === "DELETE" && path === "/api/v1/account") {
      const ses = await requireSession(request, env, true);
      if (ses instanceof Response) return ses;
      await env.DB.prepare("DELETE FROM users WHERE user_id = ?").bind(ses.user_id).run();
      return Response.json({ deleted: true });
    }

    // --- Policy Editor with Optimistic Revision Locking ---
    if (method === "GET" && path === "/api/v1/policy") {
      const ses = await requireSession(request, env, false);
      if (ses instanceof Response) return ses;
      const row = await env.DB.prepare("SELECT revision, policy_json, updated_at FROM policies WHERE user_id = ?")
        .bind(ses.user_id)
        .first<{ revision: number; policy_json: string; updated_at: string }>();
      if (!row) {
        return Response.json({ revision: 0, policy: normalizePolicyDocument(null) });
      }
      return Response.json({ revision: row.revision, policy: JSON.parse(row.policy_json), updated_at: row.updated_at });
    }

    if (method === "PUT" && path === "/api/v1/policy") {
      const ses = await requireSession(request, env, true);
      if (ses instanceof Response) return ses;
      const body = (await request.json()) as { expected_revision?: number; policy?: Record<string, unknown> };
      const expected = Number(body.expected_revision ?? 0);
      const normalized = normalizePolicyDocument(body.policy);
      const now = new Date().toISOString();

      const existing = await env.DB.prepare("SELECT revision FROM policies WHERE user_id = ?")
        .bind(ses.user_id)
        .first<{ revision: number }>();

      if (!existing) {
        if (expected !== 0) return Response.json({ error: "Revision conflict" }, { status: 409 });
        await env.DB.prepare("INSERT INTO policies (user_id, revision, policy_json, updated_at) VALUES (?, 1, ?, ?)")
          .bind(ses.user_id, JSON.stringify(normalized), now)
          .run();
        return Response.json({ revision: 1, policy: normalized });
      }

      if (existing.revision !== expected) {
        return Response.json({ error: "Revision conflict", current_revision: existing.revision }, { status: 409 });
      }
      const nextRev = existing.revision + 1;
      await env.DB.prepare("UPDATE policies SET revision = ?, policy_json = ?, updated_at = ? WHERE user_id = ? AND revision = ?")
        .bind(nextRev, JSON.stringify(normalized), now, ses.user_id, expected)
        .run();
      await appendAudit(env, ses.user_id, "policy.update", ses.user_id, { revision: nextRev });
      return Response.json({ revision: nextRev, policy: normalized });
    }

    // --- PKCE Pairing & One-Time Activation Keys ---
    if (method === "POST" && path === "/api/v1/pair/start") {
      const body = (await request.json()) as { device_name?: string; device_type?: string; verifier_challenge?: string };
      if (!body.device_name || !body.device_type || !body.verifier_challenge) {
        return Response.json({ error: "Missing pairing fields" }, { status: 400 });
      }
      const pairingId = `pair_${randomHex(12)}`;
      const scope = body.device_type === "browser" ? "browser:ingest" : "desktop:read";
      const now = new Date().toISOString();
      const expires = new Date(Date.now() + 300_000).toISOString();
      await env.DB.prepare(
        "INSERT INTO pairings (pairing_id, device_name, device_type, scope, verifier_challenge, status, expires_at, created_at) VALUES (?, ?, ?, ?, ?, 'pending', ?, ?)",
      )
        .bind(pairingId, body.device_name, body.device_type, scope, body.verifier_challenge, expires, now)
        .run();
      return Response.json({ pairing_id: pairingId, status: "pending", expires_at: expires });
    }

    if (method === "POST" && path.startsWith("/api/v1/pair/approve/")) {
      const ses = await requireSession(request, env, true);
      if (ses instanceof Response) return ses;
      const pairingId = path.split("/").pop()!;
      const res = await env.DB.prepare(
        "UPDATE pairings SET status = 'approved', user_id = ? WHERE pairing_id = ? AND status = 'pending'",
      )
        .bind(ses.user_id, pairingId)
        .run();
      if (!res.meta.changes) return Response.json({ error: "Pending pairing not found" }, { status: 404 });
      return Response.json({ pairing_id: pairingId, status: "approved" });
    }

    if (method === "POST" && path === "/api/v1/pair/exchange") {
      const body = (await request.json()) as { pairing_id?: string; verifier?: string };
      if (!body.pairing_id || !body.verifier) return Response.json({ error: "Missing pairing_id or verifier" }, { status: 400 });
      const p = await env.DB.prepare("SELECT * FROM pairings WHERE pairing_id = ?")
        .bind(body.pairing_id)
        .first<{ pairing_id: string; user_id: string; device_name: string; device_type: string; scope: string; verifier_challenge: string; status: string; expires_at: string }>();

      if (!p || p.status !== "approved" || new Date(p.expires_at).getTime() < Date.now()) {
        return Response.json({ error: "Pairing not approved or expired" }, { status: 403 });
      }
      const computed = await sha256Hex(body.verifier);
      if (computed !== p.verifier_challenge) {
        return Response.json({ error: "Invalid verifier" }, { status: 403 });
      }
      const upd = await env.DB.prepare("UPDATE pairings SET status = 'exchanged', exchanged_at = ? WHERE pairing_id = ? AND status = 'approved'")
        .bind(new Date().toISOString(), p.pairing_id)
        .run();
      if (!upd.meta.changes) return Response.json({ error: "Pairing already exchanged" }, { status: 403 });

      const deviceId = `dev_${randomHex(10)}`;
      const rawToken = `nxd_${randomHex(24)}`;
      const tokenHash = await sha256Hex(rawToken);
      await env.DB.prepare(
        "INSERT INTO devices (device_id, user_id, device_name, device_type, scope, token_hash, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
      )
        .bind(deviceId, p.user_id, p.device_name, p.device_type, p.scope, tokenHash, new Date().toISOString())
        .run();
      return Response.json({ device_id: deviceId, scope: p.scope, token: rawToken });
    }

    if (method === "POST" && path === "/api/v1/activation-keys") {
      const ses = await requireSession(request, env, true);
      if (ses instanceof Response) return ses;
      const body = (await request.json()) as { device_type?: string };
      const deviceType = body.device_type === "browser" ? "browser" : "desktop";
      const scope = deviceType === "browser" ? "browser:ingest" : "desktop:read";
      const rawKey = `nxk_${randomHex(16)}`;
      const keyHash = await sha256Hex(rawKey);
      const keyId = `key_${randomHex(8)}`;
      await env.DB.prepare(
        "INSERT INTO activation_keys (key_id, user_id, key_hash, device_type, scope, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
      )
        .bind(keyId, ses.user_id, keyHash, deviceType, scope, new Date(Date.now() + 600_000).toISOString(), new Date().toISOString())
        .run();
      return Response.json({ key_id: keyId, activation_key: rawKey, scope });
    }

    if (method === "POST" && path === "/api/v1/activation-keys/redeem") {
      const body = (await request.json()) as { activation_key?: string; device_name?: string };
      if (!body.activation_key || !body.device_name) return Response.json({ error: "Missing key or device_name" }, { status: 400 });
      const keyHash = await sha256Hex(body.activation_key);
      const k = await env.DB.prepare("SELECT * FROM activation_keys WHERE key_hash = ?")
        .bind(keyHash)
        .first<{ key_id: string; user_id: string; device_type: string; scope: string; expires_at: string; used_at: string | null }>();
      if (!k || k.used_at || new Date(k.expires_at).getTime() < Date.now()) {
        return Response.json({ error: "Invalid, used, or expired activation key" }, { status: 403 });
      }
      const upd = await env.DB.prepare("UPDATE activation_keys SET used_at = ? WHERE key_id = ? AND used_at IS NULL")
        .bind(new Date().toISOString(), k.key_id)
        .run();
      if (!upd.meta.changes) return Response.json({ error: "Activation key already redeemed" }, { status: 403 });

      const deviceId = `dev_${randomHex(10)}`;
      const rawToken = `nxd_${randomHex(24)}`;
      const tokenHash = await sha256Hex(rawToken);
      await env.DB.prepare(
        "INSERT INTO devices (device_id, user_id, device_name, device_type, scope, token_hash, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
      )
        .bind(deviceId, k.user_id, body.device_name, k.device_type, k.scope, tokenHash, new Date().toISOString())
        .run();
      return Response.json({ device_id: deviceId, scope: k.scope, token: rawToken });
    }

    // --- Scoped Browser Ingest & Desktop Read ---
    if (method === "POST" && path === "/api/v1/events/browser") {
      const dev = await requireDevice(request, env, ["browser:ingest"]);
      if (dev instanceof Response) return dev;
      const body = (await request.json()) as { platform?: string; origin?: string; event_type?: string; capability_mode?: string; metadata?: Record<string, unknown> };
      const meta = body.metadata ?? {};
      for (const k of Object.keys(meta)) {
        if (FORBIDDEN_BROWSER_KEYS.has(k.toLowerCase())) {
          return Response.json({ error: `Metadata-only violation: forbidden key ${k}` }, { status: 400 });
        }
      }
      await env.DB.prepare(
        "INSERT INTO events (user_id, timestamp, source, category, subject, capability_mode, severity, metadata_json) VALUES (?, ?, ?, ?, ?, ?, 'info', ?)",
      )
        .bind(dev.user_id, new Date().toISOString(), `browser:${dev.device_id}`, body.event_type ?? "platform_detected", body.platform ?? "unknown", body.capability_mode ?? "platform_detection", JSON.stringify(meta))
        .run();
      return Response.json({ accepted: true });
    }

    if (method === "GET" && path === "/api/v1/monitor/summary") {
      // Allow either user session or desktop:read device
      const dev = await requireDevice(request, env, ["desktop:read"]);
      let userId: string;
      if (!(dev instanceof Response)) {
        userId = dev.user_id;
      } else {
        const ses = await requireSession(request, env, false);
        if (ses instanceof Response) return ses;
        userId = ses.user_id;
      }
      const events = await env.DB.prepare("SELECT * FROM events WHERE user_id = ? ORDER BY id DESC LIMIT 50").bind(userId).all();
      const agents = await env.DB.prepare("SELECT agent_id, name, status, created_at FROM agents WHERE user_id = ?").bind(userId).all();
      return Response.json({ agents: agents.results, events: events.results });
    }

    // --- Scoped Agent Registration / Rotation / Revocation & /inspect ---
    if (method === "POST" && path === "/api/v1/agents/register") {
      const ses = await requireSession(request, env, true);
      if (ses instanceof Response) return ses;
      const body = (await request.json()) as { agent_id?: string; name?: string };
      if (!body.agent_id || !body.name) return Response.json({ error: "Missing agent_id or name" }, { status: 400 });
      const rawToken = `nxa_${randomHex(24)}`;
      const tHash = await sha256Hex(rawToken);
      await env.DB.prepare(
        "INSERT INTO agents (agent_id, user_id, name, token_hash, status, created_at, revoked_at) VALUES (?, ?, ?, ?, 'active', ?, NULL) ON CONFLICT(user_id, agent_id) DO UPDATE SET name = excluded.name, token_hash = excluded.token_hash, status = 'active', revoked_at = NULL",
      )
        .bind(body.agent_id, ses.user_id, body.name, tHash, new Date().toISOString())
        .run();
      return Response.json({ agent_id: body.agent_id, token: rawToken });
    }

    if (method === "POST" && path === "/api/v1/inspect") {
      const token = getBearer(request);
      if (!token) return Response.json({ error: "Missing agent token" }, { status: 401 });
      const tHash = await sha256Hex(token);
      const agent = await env.DB.prepare("SELECT agent_id, user_id FROM agents WHERE token_hash = ? AND status = 'active' AND revoked_at IS NULL")
        .bind(tHash)
        .first<{ agent_id: string; user_id: string }>();
      if (!agent) return Response.json({ error: "Invalid or revoked agent token" }, { status: 401 });

      const body = (await request.json()) as {
        tool_name?: string;
        sink?: string;
        payload_text?: string;
        taints?: string[];
        prompt_tokens?: number | null;
        completion_tokens?: number | null;
      };
      const policyRow = await env.DB.prepare("SELECT policy_json FROM policies WHERE user_id = ?")
        .bind(agent.user_id)
        .first<{ policy_json: string }>();
      const engine = new PolicyEngine(policyRow ? JSON.parse(policyRow.policy_json) : undefined);
      const classifier = new DataClassifier();
      const taintGuard = new TaintGuard();
      const tokenMeter = new TokenMeter();
      const trust = new TrustEvaluator();

      const clf = classifier.classify(body.payload_text ?? "");
      const pol = engine.evaluate(agent.agent_id, body.tool_name ?? "", clf.level);
      const taint = taintGuard.evaluate([...(body.taints ?? []), ...clf.suggested_taints], body.sink ?? "tool_call");
      const agentPolicy = engine.document.agents[agent.agent_id];
      const tok = tokenMeter.recordUsage(agent.agent_id, body.prompt_tokens, body.completion_tokens, agentPolicy?.token_budget ?? null);
      const allowed = pol.allowed && taint.allowed && tok.within_budget !== false;
      const trustRes = trust.evaluate({
        agent_registered: true,
        policy_allowed: pol.allowed,
        audit_chain_valid: true,
        taint_allowed: taint.allowed,
        token_within_budget: tok.within_budget,
      });
      const auditHash = await appendAudit(env, agent.user_id, "agent.inspect", agent.agent_id, {
        tool_name: body.tool_name ?? "",
        allowed,
        classification: clf.level,
      });
      return Response.json({ allowed, decision: pol, taint, classification: clf, token_status: tok, trust: trustRes, audit_hash: auditHash });
    }

    // --- WebSocket Ticket & Upgrade ---
    if (method === "POST" && path === "/api/v1/ws/ticket") {
      const ses = await requireSession(request, env, true);
      if (ses instanceof Response) return ses;
      const hub = env.MONITOR_HUB.get(env.MONITOR_HUB.idFromName(ses.user_id));
      return hub.fetch(new Request("https://hub.internal/ticket", { method: "POST", body: JSON.stringify({ user_id: ses.user_id }) }));
    }

    if (path === "/api/v1/ws") {
      if (url.searchParams.has("token") || url.searchParams.has("ticket")) {
        return Response.json({ error: "Credentials in query strings are forbidden" }, { status: 400 });
      }
      const hubId = url.searchParams.get("hub") ?? "default";
      const hub = env.MONITOR_HUB.get(env.MONITOR_HUB.idFromName(hubId));
      return hub.fetch(request);
    }

    return Response.json({ error: "Not found" }, { status: 404 });
  },
};
