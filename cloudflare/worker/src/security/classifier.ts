export type DataLevel = "PUBLIC" | "INTERNAL" | "CONFIDENTIAL" | "RESTRICTED";

const LEVEL_RANK: Record<DataLevel, number> = {
  PUBLIC: 0,
  INTERNAL: 1,
  CONFIDENTIAL: 2,
  RESTRICTED: 3,
};

export interface ClassificationFinding {
  finding_type: string;
  level: DataLevel;
  count: number;
}

export interface ClassificationResult {
  level: DataLevel;
  findings: ClassificationFinding[];
  suggested_taints: string[];
}

const PATTERNS: Array<[string, DataLevel, string, RegExp]> = [
  ["private_key", "RESTRICTED", "SECRET", /-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----/g],
  ["aws_access_key", "RESTRICTED", "SECRET", /\bAKIA[0-9A-Z]{16}\b/g],
  ["api_secret_token", "RESTRICTED", "SECRET", /\b(?:sk-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{30,}|xox[baprs]-[A-Za-z0-9-]{10,})\b/g],
  ["jwt_token", "RESTRICTED", "SECRET", /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g],
  ["ssn", "CONFIDENTIAL", "PII", /\b\d{3}-\d{2}-\d{4}\b/g],
  ["email_address", "CONFIDENTIAL", "PII", /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g],
  ["internal_marker", "INTERNAL", "USER_INPUT", /\b(?:INTERNAL ONLY|COMPANY CONFIDENTIAL|DO NOT DISTRIBUTE)\b/gi],
];

export class DataClassifier {
  classify(text: string): ClassificationResult {
    if (!text) {
      return { level: "PUBLIC", findings: [], suggested_taints: [] };
    }
    let highest: DataLevel = "PUBLIC";
    const findings: ClassificationFinding[] = [];
    const taints: string[] = [];

    for (const [findingType, level, taint, regex] of PATTERNS) {
      const matches = text.match(regex);
      if (matches && matches.length > 0) {
        findings.push({ finding_type: findingType, level, count: matches.length });
        if (LEVEL_RANK[level] > LEVEL_RANK[highest]) {
          highest = level;
        }
        if (!taints.includes(taint)) {
          taints.push(taint);
        }
      }
    }
    return { level: highest, findings, suggested_taints: taints };
  }
}
