/**
 * Platform detection & metadata-only DOM observer registry.
 *
 * All DOM observers remain disabled (`observationAvailable: false`, `verified: false`)
 * until manually verified against live websites.
 * Never detects desktop apps from the extension or inspects/blocks prompts silently.
 */
export const PLATFORM_REGISTRY = [
  {
    id: "chatgpt",
    name: "ChatGPT",
    hosts: ["chatgpt.com"],
    originPattern: "https://chatgpt.com/*",
    observationAvailable: false,
    verified: false,
  },
  {
    id: "claude",
    name: "Claude",
    hosts: ["claude.ai"],
    originPattern: "https://claude.ai/*",
    observationAvailable: false,
    verified: false,
  },
  {
    id: "gemini",
    name: "Gemini",
    hosts: ["gemini.google.com"],
    originPattern: "https://gemini.google.com/*",
    observationAvailable: false,
    verified: false,
  },
  {
    id: "copilot_ms",
    name: "Microsoft Copilot",
    hosts: ["copilot.microsoft.com"],
    originPattern: "https://copilot.microsoft.com/*",
    observationAvailable: false,
    verified: false,
  },
  {
    id: "perplexity",
    name: "Perplexity",
    hosts: ["www.perplexity.ai", "perplexity.ai"],
    originPattern: "https://www.perplexity.ai/*",
    observationAvailable: false,
    verified: false,
  },
  {
    id: "grok",
    name: "Grok",
    hosts: ["grok.com"],
    originPattern: "https://grok.com/*",
    observationAvailable: false,
    verified: false,
  },
  {
    id: "deepseek",
    name: "DeepSeek",
    hosts: ["chat.deepseek.com"],
    originPattern: "https://chat.deepseek.com/*",
    observationAvailable: false,
    verified: false,
  },
  {
    id: "mistral",
    name: "Mistral",
    hosts: ["chat.mistral.ai"],
    originPattern: "https://chat.mistral.ai/*",
    observationAvailable: false,
    verified: false,
  },
  {
    id: "qwen",
    name: "Qwen",
    hosts: ["chat.qwen.ai"],
    originPattern: "https://chat.qwen.ai/*",
    observationAvailable: false,
    verified: false,
  },
  {
    id: "github_copilot",
    name: "GitHub Copilot",
    hosts: ["github.com"],
    originPattern: "https://github.com/*",
    observationAvailable: false,
    verified: false,
  },
  {
    id: "cursor_windsurf_web",
    name: "Cursor / Windsurf Web Agents",
    hosts: ["cursor.com", "codeium.com"],
    originPattern: "https://cursor.com/*",
    observationAvailable: false,
    verified: false,
  },
];

/**
 * Detect a supported AI platform from a tab URL (metadata-only, never inspects prompts).
 */
export function detectPlatformFromUrl(rawUrl) {
  if (!rawUrl) return null;
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return null;
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    return null;
  }
  const hostname = parsed.hostname.toLowerCase();
  for (const entry of PLATFORM_REGISTRY) {
    if (entry.hosts.includes(hostname)) {
      return {
        ...entry,
        origin: parsed.origin,
      };
    }
  }
  return null;
}
