// Tab-memory-only session state & AI provider key scratchpad (never persisted or uploaded)
let sessionToken = null;
let csrfToken = null;
let currentPolicyRevision = 0;
let tabMemoryProviderKey = "";

async function apiFetch(path, options = {}) {
  const headers = { "Content-Type": "application/json", ...(options.headers || {}) };
  if (sessionToken) headers["Authorization"] = `Bearer ${sessionToken}`;
  if (csrfToken && options.method && options.method !== "GET") headers["X-CSRF-Token"] = csrfToken;
  return fetch(`/api/v1${path}`, { ...options, headers });
}

document.getElementById("registerBtn")?.addEventListener("click", async () => {
  const email = document.getElementById("emailInput").value;
  const password = document.getElementById("passwordInput").value;
  const res = await apiFetch("/auth/register", { method: "POST", body: JSON.stringify({ email, password }) });
  const data = await res.json();
  document.getElementById("authMsg").textContent = res.ok ? "Registered. Check email for verification token." : data.error;
});

document.getElementById("loginBtn")?.addEventListener("click", async () => {
  const email = document.getElementById("emailInput").value;
  const password = document.getElementById("passwordInput").value;
  const res = await apiFetch("/auth/login", { method: "POST", body: JSON.stringify({ email, password }) });
  const data = await res.json();
  if (res.ok) {
    sessionToken = data.token;
    csrfToken = data.csrf_token;
    document.getElementById("authMsg").textContent = `Logged in as ${data.user_id}`;
  } else {
    document.getElementById("authMsg").textContent = data.error;
  }
});

document.getElementById("loadPolicyBtn")?.addEventListener("click", async () => {
  const res = await apiFetch("/policy");
  const data = await res.json();
  if (res.ok) {
    currentPolicyRevision = data.revision;
    document.getElementById("policyRev").textContent = String(data.revision);
    document.getElementById("policyEditor").value = JSON.stringify(data.policy, null, 2);
  }
});

document.getElementById("savePolicyBtn")?.addEventListener("click", async () => {
  const policy = JSON.parse(document.getElementById("policyEditor").value);
  const res = await apiFetch("/policy", {
    method: "PUT",
    body: JSON.stringify({ expected_revision: currentPolicyRevision, policy }),
  });
  const data = await res.json();
  if (res.ok) {
    currentPolicyRevision = data.revision;
    document.getElementById("policyRev").textContent = String(data.revision);
    document.getElementById("policyMsg").textContent = `Saved revision ${data.revision}`;
  } else {
    document.getElementById("policyMsg").textContent = data.error || "Save failed";
  }
});

document.getElementById("approvePairBtn")?.addEventListener("click", async () => {
  const pid = document.getElementById("pairingIdInput").value.trim();
  const res = await apiFetch(`/pair/approve/${encodeURIComponent(pid)}`, { method: "POST" });
  const data = await res.json();
  document.getElementById("deviceMsg").textContent = res.ok ? `Approved ${pid}` : data.error;
});

document.getElementById("genKeyBtn")?.addEventListener("click", async () => {
  const res = await apiFetch("/activation-keys", { method: "POST", body: JSON.stringify({ device_type: "desktop" }) });
  const data = await res.json();
  document.getElementById("deviceMsg").textContent = res.ok ? `One-time key: ${data.activation_key}` : data.error;
});

document.getElementById("scratchpadKey")?.addEventListener("input", (e) => {
  tabMemoryProviderKey = e.target.value;
  document.getElementById("scratchpadStatus").textContent = tabMemoryProviderKey
    ? `Held in tab memory only (${tabMemoryProviderKey.length} chars; never uploaded)`
    : "Empty";
});

document.getElementById("clearScratchpadBtn")?.addEventListener("click", () => {
  tabMemoryProviderKey = "";
  document.getElementById("scratchpadKey").value = "";
  document.getElementById("scratchpadStatus").textContent = "Empty";
});
