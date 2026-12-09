/**
 * PKCE-style verifier and SHA-256 hex challenge helper (no manual bearer token copying).
 */
export function generateVerifier(byteLength = 32) {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export async function sha256Hex(input) {
  const data = new TextEncoder().encode(input);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

export async function createPkcePair() {
  const verifier = generateVerifier(32);
  const verifierChallenge = await sha256Hex(verifier);
  return { verifier, verifierChallenge };
}
