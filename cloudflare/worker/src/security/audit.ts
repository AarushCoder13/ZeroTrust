export const GENESIS_HASH = "0".repeat(64);

function sortKeysDeep(val: unknown): unknown {
  if (Array.isArray(val)) {
    return val.map(sortKeysDeep);
  }
  if (val !== null && typeof val === "object") {
    const out: Record<string, unknown> = {};
    for (const k of Object.keys(val as Record<string, unknown>).sort()) {
      out[k] = sortKeysDeep((val as Record<string, unknown>)[k]);
    }
    return out;
  }
  return val;
}

export function canonicalJson(obj: Record<string, unknown>): string {
  return JSON.stringify(sortKeysDeep(obj));
}

export async function sha256Hex(input: string): Promise<string> {
  const bytes = new TextEncoder().encode(input);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

export async function computeEntryHash(payloadWithoutHash: Record<string, unknown>): Promise<string> {
  return sha256Hex(canonicalJson(payloadWithoutHash));
}

export interface AuditEntry {
  seq: number;
  timestamp: string;
  event_type: string;
  actor: string;
  metadata: Record<string, unknown>;
  prev_hash: string;
  entry_hash: string;
}

export async function verifyAuditEntries(entries: AuditEntry[]): Promise<{ valid: boolean; count: number; last_hash: string; error?: string }> {
  let expectedPrev = GENESIS_HASH;
  let expectedSeq = 1;

  for (let i = 0; i < entries.length; i++) {
    const e = entries[i];
    if (e.seq !== expectedSeq) {
      return { valid: false, count: i, last_hash: expectedPrev, error: `seq mismatch at ${i}` };
    }
    if (e.prev_hash !== expectedPrev) {
      return { valid: false, count: i, last_hash: expectedPrev, error: `prev_hash mismatch at ${i}` };
    }
    const recomputed = await computeEntryHash({
      seq: e.seq,
      timestamp: e.timestamp,
      event_type: e.event_type,
      actor: e.actor,
      metadata: e.metadata,
      prev_hash: e.prev_hash,
    });
    if (e.entry_hash !== recomputed) {
      return { valid: false, count: i, last_hash: expectedPrev, error: `entry_hash mismatch at ${i}` };
    }
    expectedPrev = recomputed;
    expectedSeq++;
  }
  return { valid: true, count: entries.length, last_hash: expectedPrev };
}
