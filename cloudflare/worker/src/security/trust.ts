export interface TrustAssessment {
  posture: "verified" | "degraded" | "untrusted" | "unknown";
  score: number | null;
  factors: string[];
}

export interface TrustInput {
  agent_registered: boolean;
  policy_allowed: boolean;
  audit_chain_valid: boolean;
  taint_allowed: boolean;
  token_within_budget?: boolean | null;
}

export class TrustEvaluator {
  evaluate(input: TrustInput): TrustAssessment {
    if (!input.agent_registered) {
      return { posture: "untrusted", score: 0, factors: ["agent_not_registered"] };
    }
    const factors: string[] = ["agent_registered"];
    let score = 40;

    if (input.policy_allowed) {
      score += 25;
      factors.push("policy_allowed");
    } else {
      factors.push("policy_denied");
    }

    if (input.taint_allowed) {
      score += 20;
      factors.push("taint_clear");
    } else {
      factors.push("taint_blocked");
    }

    if (input.audit_chain_valid) {
      score += 15;
      factors.push("audit_chain_valid");
    } else {
      factors.push("audit_chain_invalid");
    }

    if (input.token_within_budget === false) {
      score = Math.max(0, score - 25);
      factors.push("token_budget_exceeded");
    } else if (input.token_within_budget === true) {
      factors.push("token_within_budget");
    } else {
      factors.push("token_usage_unavailable");
    }

    let posture: TrustAssessment["posture"];
    if (!input.policy_allowed || !input.taint_allowed || !input.audit_chain_valid) {
      posture = !input.policy_allowed || !input.taint_allowed ? "untrusted" : "degraded";
    } else if (input.token_within_budget === false) {
      posture = "degraded";
    } else {
      posture = "verified";
    }

    return { posture, score, factors };
  }
}
