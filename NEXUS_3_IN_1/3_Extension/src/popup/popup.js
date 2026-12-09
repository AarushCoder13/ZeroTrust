import { getBrowserApi, storageGet } from "../shared/browser-api.js";

const api = getBrowserApi();

document.querySelectorAll(".tab-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
    document.querySelectorAll(".panel").forEach((p) => p.classList.remove("active"));
    btn.classList.add("active");
    document.getElementById(`tab-${btn.dataset.tab}`).classList.add("active");
  });
});

document.getElementById("closeBtn")?.addEventListener("click", () => {
  window.close();
});

document.getElementById("openOptionsBtn")?.addEventListener("click", () => {
  api?.runtime?.openOptionsPage?.();
});

async function init() {
  const cfg = await storageGet(["deviceId", "deviceScope", "connectionMode", "cloudOrigin"]);
  const badge = document.getElementById("connBadge");
  const details = document.getElementById("pairingDetails");
  const bannerTitle = document.getElementById("bannerTitle");
  const bannerSub = document.getElementById("bannerSub");
  const trustRing = document.getElementById("trustRing");

  if (cfg.deviceId) {
    badge.textContent = cfg.connectionMode === "cloud" ? "Paired (Cloud)" : "Paired (Local)";
    badge.classList.add("paired");
    bannerTitle.textContent = "Paired · Metadata Detection";
    bannerSub.textContent = "URL detection active · DOM observers disabled";
    details.textContent = `Device: ${cfg.deviceId} · Scope: ${cfg.deviceScope || "browser:ingest"} · Mode: ${cfg.connectionMode || "local"}`;
    trustRing.textContent = "N/A";
  } else {
    badge.textContent = "Unpaired";
    badge.classList.remove("paired");
    bannerTitle.textContent = "Unpaired · Local Mode";
    bannerSub.textContent = "Pair in Settings to forward platform metadata";
    details.textContent = "Not paired. Use Settings to start PKCE pairing.";
    trustRing.textContent = "N/A";
  }

  if (api?.runtime?.sendMessage) {
    api.runtime.sendMessage({ type: "DETECT_ACTIVE_TAB" }, async (resp) => {
      const titleEl = document.getElementById("platformTitle");
      const statusEl = document.getElementById("platformStatus");
      const timeEl = document.getElementById("platformTime");
      timeEl.textContent = new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
      if (resp?.detected) {
        titleEl.textContent = resp.detected.name.toUpperCase();
        statusEl.textContent = `${resp.detected.origin} · DOM observer disabled (verified: false)`;
      } else {
        const stored = await storageGet(["recentDetections"]);
        const latest = Array.isArray(stored.recentDetections) ? stored.recentDetections[0] : null;
        if (latest) {
          titleEl.textContent = `LAST: ${latest.name.toUpperCase()}`;
          statusEl.textContent = `${latest.origin} · ${new Date(latest.detectedAt).toLocaleTimeString()}`;
        } else {
          titleEl.textContent = "NO AI PLATFORM DETECTED";
          statusEl.textContent = "Active tab is not a supported AI web platform.";
        }
      }
    });
  }
}

init();
