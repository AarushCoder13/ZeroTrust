export const CLASSIFICATION_RANKS: Record<string, number> = {
  PUBLIC: 0,
  INTERNAL: 1,
  CONFIDENTIAL: 2,
  RESTRICTED: 3,
};

export interface AgentPolicy {
  enabled: boolean;
  allowed_tools: string[];
  denied_tools: string[];
  max_classification: string;
  token_budget?: number | null;
}

export interface PolicyDocument {
  version: number;
  default_action: "deny" | "allow";
  agents: Record<string, AgentPolicy>;
}

export interface PolicyDecision {
  allowed: boolean;
  reason: string;
  agent_id: string;
  tool_name: string;
  classification: string;
}

export function normalizePolicyDocument(raw: Partial<PolicyDocument> | null | undefined): PolicyDocument {
  const agents: Record<string, AgentPolicy> = {};
  const rawAgents = raw?.agents ?? {};
  for (const [agentId, cfg] of Object.entries(rawAgents)) {
    const maxCls = String(cfg?.max_classification ?? "INTERNAL").toUpperCase();
    agents[agentId] = {
      enabled: cfg?.enabled !== undefined ? Boolean(cfg.enabled) : true,
      allowed_tools: Array.isArray(cfg?.allowed_tools) ? cfg.allowed_tools.map(String) : [],
      denied_tools: Array.isArray(cfg?.denied_tools) ? cfg.denied_tools.map(String) : [],
      max_classification: maxCls in CLASSIFICATION_RANKS ? maxCls : "PUBLIC",
      token_budget: cfg?.token_budget !== undefined && cfg?.token_budget !== null ? Number(cfg.token_budget) : null,
    };
  }
  const defAction = String(raw?.default_action ?? "deny").toLowerCase();
  return {
    version: Number(raw?.version ?? 1),
    default_action: defAction === "allow" ? "allow" : "deny",
    agents,
  };
}

export class PolicyEngine {
  readonly document: PolicyDocument;

  constructor(document?: Partial<PolicyDocument>) {
    this.document = normalizePolicyDocument(document);
  }

  evaluate(agentId: string, toolName: string, classification = "PUBLIC"): PolicyDecision {
    const clsUpper = classification.toUpperCase();
    if (!(clsUpper in CLASSIFICATION_RANKS)) {
      return {
        allowed: false,
        reason: "default_deny:unknown_classification",
        agent_id: agentId,
        tool_name: toolName,
        classification: clsUpper,
      };
    }

    const agent = this.document.agents[agentId];
    if (!agent) {
      return {
        allowed: false,
        reason: "default_deny:unknown_agent",
        agent_id: agentId,
        tool_name: toolName,
        classification: clsUpper,
      };
    }

    if (!agent.enabled) {
      return {
        allowed: false,
        reason: "deny:agent_disabled",
        agent_id: agentId,
        tool_name: toolName,
        classification: clsUpper,
      };
    }

    if (agent.denied_tools.includes(toolName)) {
      return {
        allowed: false,
        reason: "deny:tool_explicitly_denied",
        agent_id: agentId,
        tool_name: toolName,
        classification: clsUpper,
      };
    }

    if (!agent.allowed_tools.includes(toolName) && !agent.allowed_tools.includes("*")) {
      return {
        allowed: false,
        reason: "default_deny:tool_not_allowed",
        agent_id: agentId,
        tool_name: toolName,
        classification: clsUpper,
      };
    }

    if (CLASSIFICATION_RANKS[clsUpper] > CLASSIFICATION_RANKS[agent.max_classification]) {
      return {
        allowed: false,
        reason: "deny:classification_exceeded",
        agent_id: agentId,
        tool_name: toolName,
        classification: clsUpper,
      };
    }

    return {
      allowed: true,
      reason: "allow:policy_matched",
      agent_id: agentId,
      tool_name: toolName,
      classification: clsUpper,
    };
  }
}
