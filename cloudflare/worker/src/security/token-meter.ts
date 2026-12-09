export interface TokenStatus {
  agent_id: string;
  status: "reported" | "unavailable";
  total_tokens: number | null;
  budget: number | null;
  within_budget: boolean | null;
}

export class TokenMeter {
  private readonly usage = new Map<string, number>();

  recordUsage(
    agentId: string,
    promptTokens: number | null | undefined,
    completionTokens: number | null | undefined,
    budget: number | null = null,
  ): TokenStatus {
    if ((promptTokens === null || promptTokens === undefined) && (completionTokens === null || completionTokens === undefined)) {
      return this.getStatus(agentId, budget);
    }
    const added = Math.max(0, Number(promptTokens ?? 0)) + Math.max(0, Number(completionTokens ?? 0));
    this.usage.set(agentId, (this.usage.get(agentId) ?? 0) + added);
    return this.getStatus(agentId, budget);
  }

  getStatus(agentId: string, budget: number | null = null): TokenStatus {
    if (!this.usage.has(agentId)) {
      return {
        agent_id: agentId,
        status: "unavailable",
        total_tokens: null,
        budget,
        within_budget: null,
      };
    }
    const total = this.usage.get(agentId)!;
    const within = budget === null ? true : total <= budget;
    return {
      agent_id: agentId,
      status: "reported",
      total_tokens: total,
      budget,
      within_budget: within,
    };
  }
}
