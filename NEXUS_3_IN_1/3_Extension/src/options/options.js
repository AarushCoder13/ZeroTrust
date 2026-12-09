import { getBrowserApi, hasHostPermission, requestHostPermission, storageGet, storageSet } from "../shared/browser-api.js";
import { PLATFORM_REGISTRY } from "../shared/platforms.js";

const api = getBrowserApi();

async function init() {
  const cfg = await storageGet(["connectionMode", "cloudOrigin", "deviceId"]);
  const modeRadio = document.querySelector(`input[name="mode"][value="${cfg.connectionMode || "local"}"]`);
  if (modeRadio) modeRadio.checked = true;
  if (cfg.cloudOrigin) document.getElementById("cloudOrigin").value = cfg.cloudOrigin;
  if (cfg.deviceId) {
    document.getElementById("pairMsg").textContent = `Currently paired as ${cfg.deviceId}.`;
  }

  const siteList = document.getElementById("siteList");
  for (const p of PLATFORM_REGISTRY) {
    const granted = await hasHostPermission(p.originPattern);
    const row = document.createElement("div");
    row.style.marginBottom = "8px";
    row.innerHTML = `<span><strong>${p.name}</strong> (${p.originPattern}) — Observer: <code>verified: ${p.verified}</code></span> `;
    const btn = document.createElement("button");
    btn.textContent = granted ? "Permission Granted" : "Grant Site Permission";
    btn.disabled = granted;
    btn.addEventListener("click", async () => {
      const ok = await requestHostPermission(p.originPattern);
      btn.textContent = ok ? "Permission Granted" : "Denied";
      btn.disabled = ok;
    });
    row.appendChild(btn);
    siteList.appendChild(row);
  }
}

document.getElementById("saveModeBtn")?.addEventListener("click", async () => {
  const mode = document.querySelector('input[name="mode"]:checked')?.value || "local";
  const cloudOrigin = document.getElementById("cloudOrigin").value.trim();
  const msg = document.getElementById("modeMsg");

  if (mode === "cloud" && !cloudOrigin.startsWith("https://")) {
    msg.textContent = "NEXUS Cloud requires an https:// origin.";
    return;
  }
  const pattern = mode === "local" ? "http://127.0.0.1:8765/*" : `${new URL(cloudOrigin).origin}/*`;
  const granted = await requestHostPermission(pattern);
  await storageSet({ connectionMode: mode, cloudOrigin });
  msg.textContent = granted
    ? `Saved (${mode}) and host permission granted.`
    : `Saved (${mode}), but host permission was not granted.`;
});

document.getElementById("pairStartBtn")?.addEventListener("click", async () => {
  const msg = document.getElementById("pairMsg");
  const cfg = await storageGet(["connectionMode", "cloudOrigin"]);
  const mode = cfg.connectionMode || "local";
  const pattern =
    mode === "cloud" && cfg.cloudOrigin
      ? `${new URL(cfg.cloudOrigin).origin}/*`
      : "http://127.0.0.1:8765/*";

  if (!(await hasHostPermission(pattern))) {
    const granted = await requestHostPermission(pattern);
    if (!granted) {
      msg.textContent = `Host permission for ${pattern} is required to pair.`;
      return;
    }
  }

  msg.textContent = "Starting PKCE pairing (make sure NEXUS.exe is running)...";
  api?.runtime?.sendMessage({ type: "PAIR_START", deviceName: "Brave Extension" }, (resp) => {
    if (resp?.ok) {
      const approvalUrl = resp.data.approval_url || "http://127.0.0.1:8765/";
      msg.textContent = `Pairing ${resp.data.pairing_id} pending. Approve it in NEXUS.exe (Settings) or ${approvalUrl}, then click "Check Approval & Complete Pairing".`;
      api?.tabs?.create?.({ url: approvalUrl });
    } else {
      msg.textContent = `Pairing failed: ${resp?.error || "Make sure NEXUS.exe is running on 127.0.0.1:8765"}`;
    }
  });
});

document.getElementById("pairCheckBtn")?.addEventListener("click", () => {
  const msg = document.getElementById("pairMsg");
  api?.runtime?.sendMessage({ type: "PAIR_COMPLETE" }, (resp) => {
    if (resp?.ok && resp.data?.paired) {
      msg.textContent = `Paired! Device ID: ${resp.data.deviceId} (scope: ${resp.data.scope})`;
    } else {
      msg.textContent = `Not paired yet (status: ${resp?.data?.status || resp?.error || "pending"}).`;
    }
  });
});

init();
