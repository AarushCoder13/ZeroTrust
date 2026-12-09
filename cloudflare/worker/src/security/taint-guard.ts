export type TaintLabel = "UNTRUSTED_WEB" | "PII" | "SECRET" | "USER_INPUT" | "LOCAL_FILE";

const BLOCKED_SINKS: Record<TaintLabel, Set<string>> = {
  SECRET: new Set(["external_http", "shell_exec", "llm_prompt", "public_post"]),
  PII: new Set(["external_http", "shell_exec", "public_post"]),
  UNTRUSTED_WEB: new Set(["shell_exec", "file_write", "credential_read"]),
  USER_INPUT: new Set(),
  LOCAL_FILE: new Set(["public_post"]),
};

const KNOWN_LABELS = new Set<string>(Object.keys(BLOCKED_SINKS));
const HIGH_RISK_SINKS = new Set(["external_http", "shell_exec", "file_write", "llm_prompt"]);

export interface TaintDecision {
  allowed: boolean;
  sink: string;
  active_taints: string[];
  blocked_reasons: string[];
}

export class TaintGuard {
  evaluate(taints: string[], sink: string): TaintDecision {
    const normalizedSink = sink.trim().toLowerCase();
    const active: string[] = [];
    const blocked: string[] = [];

    for (const raw of taints) {
      const upper = String(raw).trim().toUpperCase();
      if (!upper) continue;
      if (!active.includes(upper)) active.push(upper);

      if (!KNOWN_LABELS.has(upper)) {
        if (HIGH_RISK_SINKS.has(normalizedSink)) {
          blocked.push(`unknown_taint:${upper}->sink:${normalizedSink}`);
        }
        continue;
      }

      const label = upper as TaintLabel;
      if (BLOCKED_SINKS[label].has(normalizedSink)) {
        blocked.push(`taint:${label}->blocked_sink:${normalizedSink}`);
      }
    }

    return {
      allowed: blocked.length === 0,
      sink: normalizedSink,
      active_taints: active,
      blocked_reasons: blocked,
    };
  }
}
