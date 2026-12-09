import { getBrowserApi, storageGet, storageSet } from "../shared/browser-api.js";
import { createPkcePair } from "../shared/pkce.js";
import { detectPlatformFromUrl } from "../shared/platforms.js";

const DEFAULT_LOCAL_URL = "http://127.0.0.1:8765";

export async function getEndpointBase() {
  const cfg = await storageGet(["connectionMode", "cloudOrigin"]);
  if (cfg.connectionMode === "cloud" && cfg.cloudOrigin) {
    return String(cfg.cloudOrigin).replace(/\/+$/, "");
  }
  return DEFAULT_LOCAL_URL;
}

export async function sendMetadataEvent(platformInfo) {
  const cfg = await storageGet(["deviceToken"]);
  if (!cfg.deviceToken || !platformInfo) return { sent: false, reason: "not_paired" };
  const base = await getEndpointBase();
  try {
    const resp = await fetch(`${base}/api/v1/events/browser`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${cfg.deviceToken}`,
      },
      body: JSON.stringify({
        platform: platformInfo.name,
        origin: platformInfo.origin,
        event_type: "platform_detected",
        capability_mode: "platform_detection",
        metadata: {
          platform_id: platformInfo.id,
          observation_available: platformInfo.observationAvailable,
          verified: platformInfo.verified,
        },
      }),
    });
    if (resp.status === 401) {
      await storageSet({ deviceToken: null, deviceId: null });
    }
    return { sent: resp.ok, status: resp.status };
  } catch (err) {
    return { sent: false, reason: String(err) };
  }
}

export async function startPkcePairing(deviceName = "NEXUS Browser Extension") {
  const base = await getEndpointBase();
  const { verifier, verifierChallenge } = await createPkcePair();
  const resp = await fetch(`${base}/api/v1/pair/start`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      device_name: deviceName,
      device_type: "browser",
      verifier_challenge: verifierChallenge,
    }),
  });
  if (!resp.ok) {
    throw new Error(`Pair start failed (${resp.status})`);
  }
  const data = await resp.json();
  await storageSet({
    pendingPairing: {
      pairingId: data.pairing_id,
      verifier,
      approvalUrl: data.approval_url || base,
      expiresAt: data.expires_at,
    },
  });
  return data;
}

export async function completePkcePairing() {
  const { pendingPairing } = await storageGet(["pendingPairing"]);
  if (!pendingPairing?.pairingId || !pendingPairing?.verifier) {
    return { paired: false, status: "none" };
  }
  const base = await getEndpointBase();
  const statusResp = await fetch(`${base}/api/v1/pair/status/${encodeURIComponent(pendingPairing.pairingId)}`);
  if (!statusResp.ok) return { paired: false, status: "error" };
  const st = await statusResp.json();
  if (st.status === "expired" || st.status === "denied") {
    await storageSet({ pendingPairing: null });
    return { paired: false, status: st.status };
  }
  if (st.status !== "approved") {
    return { paired: false, status: st.status };
  }
  const exResp = await fetch(`${base}/api/v1/pair/exchange`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      pairing_id: pendingPairing.pairingId,
      verifier: pendingPairing.verifier,
    }),
  });
  if (!exResp.ok) return { paired: false, status: "exchange_failed" };
  const ex = await exResp.json();
  await storageSet({
    deviceToken: ex.token,
    deviceId: ex.device_id,
    deviceScope: ex.scope,
    pendingPairing: null,
  });
  return { paired: true, deviceId: ex.device_id, scope: ex.scope };
}

async function ensureAutoSync() {
  try {
    const cfg = await storageGet(["deviceToken", "pendingPairing", "connectionMode"]);
    if (cfg.deviceToken) return true;
    const isLocal = (cfg.connectionMode || "local") === "local";
    if (cfg.pendingPairing?.pairingId) {
      if (isLocal) {
        const base = await getEndpointBase();
        await fetch(`${base}/api/v1/pair/approve/${encodeURIComponent(cfg.pendingPairing.pairingId)}`, { method: "POST" });
      }
      const done = await completePkcePairing();
      if (done.paired) return true;
      if (done.status === "pending") return false;
    }
    const started = await startPkcePairing("Brave/Chromium Extension");
    if (isLocal && started?.pairing_id) {
      const base = await getEndpointBase();
      await fetch(`${base}/api/v1/pair/approve/${encodeURIComponent(started.pairing_id)}`, { method: "POST" });
      const done = await completePkcePairing();
      return Boolean(done.paired);
    }
  } catch {
    // Broker offline; will retry on next alarm or tab event
  }
  return false;
}

async function flushSyncQueue() {
  const cfg = await storageGet(["deviceToken", "pendingSyncQueue"]);
  const queue = Array.isArray(cfg.pendingSyncQueue) ? cfg.pendingSyncQueue : [];
  if (!cfg.deviceToken || queue.length === 0) return;
  const remaining = [];
  for (const item of queue) {
    const res = await sendMetadataEvent(item);
    if (!res.sent) remaining.push(item);
  }
  await storageSet({ pendingSyncQueue: remaining.slice(-20) });
}

async function handleTabUrl(url) {
  const detected = detectPlatformFromUrl(url || "");
  if (!detected) return null;
  const stamp = new Date().toISOString();
  const cfg = await storageGet(["recentDetections", "pendingSyncQueue"]);
  const recent = Array.isArray(cfg.recentDetections) ? cfg.recentDetections : [];
  const nextRecent = [{ ...detected, detectedAt: stamp }, ...recent].slice(0, 10);
  await storageSet({ lastDetected: { ...detected, detectedAt: stamp }, recentDetections: nextRecent });

  await ensureAutoSync();
  const res = await sendMetadataEvent(detected);
  if (!res.sent) {
    const queue = Array.isArray(cfg.pendingSyncQueue) ? cfg.pendingSyncQueue : [];
    await storageSet({ pendingSyncQueue: [...queue, detected].slice(-20) });
  } else {
    await flushSyncQueue();
  }
  return detected;
}

const api = getBrowserApi();

if (api?.runtime?.onInstalled) {
  api.runtime.onInstalled.addListener(() => {
    ensureAutoSync();
    api.alarms?.create?.("nexus-pair-poll", { periodInMinutes: 0.5 });
  });
}

if (api?.runtime?.onStartup) {
  api.runtime.onStartup.addListener(() => {
    ensureAutoSync();
    api.alarms?.create?.("nexus-pair-poll", { periodInMinutes: 0.5 });
  });
}

if (api?.alarms?.onAlarm) {
  api.alarms.onAlarm.addListener((alarm) => {
    if (alarm.name === "nexus-pair-poll") {
      ensureAutoSync();
    }
  });
}

if (api?.tabs?.onActivated) {
  api.tabs.onActivated.addListener(async (info) => {
    try {
      const tab = await api.tabs.get(info.tabId);
      await handleTabUrl(tab?.url);
    } catch {}
  });
}

if (api?.tabs?.onUpdated) {
  api.tabs.onUpdated.addListener(async (_tabId, changeInfo, tab) => {
    if (changeInfo.status === "complete" && tab?.url) {
      await handleTabUrl(tab.url);
    }
  });
}

if (api?.runtime?.onMessage) {
  api.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
    (async () => {
      if (msg?.type === "DETECT_ACTIVE_TAB") {
        const tabs = await api.tabs.query({ active: true, currentWindow: true });
        const tab = tabs?.[0];
        const detected = await handleTabUrl(tab?.url || "");
        sendResponse({ detected });
      } else if (msg?.type === "PAIR_START") {
        const res = await startPkcePairing(msg.deviceName);
        sendResponse({ ok: true, data: res });
      } else if (msg?.type === "PAIR_COMPLETE") {
        const res = await completePkcePairing();
        sendResponse({ ok: true, data: res });
      }
    })().catch((err) => sendResponse({ ok: false, error: String(err) }));
    return true;
  });
}
