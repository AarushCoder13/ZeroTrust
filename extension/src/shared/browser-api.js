/**
 * Cross-browser MV3 compatibility layer (Chromium `chrome.*` / Firefox `browser.*`).
 */
export function getBrowserApi() {
  if (typeof globalThis.browser !== "undefined" && globalThis.browser?.runtime) {
    return globalThis.browser;
  }
  if (typeof globalThis.chrome !== "undefined" && globalThis.chrome?.runtime) {
    return globalThis.chrome;
  }
  return null;
}

export async function storageGet(keys) {
  const api = getBrowserApi();
  if (!api?.storage?.local) return {};
  return await api.storage.local.get(keys);
}

export async function storageSet(items) {
  const api = getBrowserApi();
  if (!api?.storage?.local) return;
  await api.storage.local.set(items);
}

export async function requestHostPermission(originPattern) {
  const api = getBrowserApi();
  if (!api?.permissions?.request) return false;
  return await api.permissions.request({ origins: [originPattern] });
}

export async function hasHostPermission(originPattern) {
  const api = getBrowserApi();
  if (!api?.permissions?.contains) return false;
  return await api.permissions.contains({ origins: [originPattern] });
}
