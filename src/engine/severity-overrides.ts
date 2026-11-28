import type { Finding, Severity } from '../rules/types.js';
import { SEVERITY_LEVELS } from '../rules/types.js';

/** Per-rule override value: a severity (any case) or 'off' to drop the rule's findings. */
export type RuleSeverityOverride = Severity | Lowercase<Severity> | 'off' | 'OFF';

/**
 * Applies per-rule severity overrides from config (e.g. `{ "ST-002": "off", "DY-002": "LOW" }`).
 * Rule IDs and values are matched case-insensitively. Unknown values are ignored
 * (validation is the config loader's job). Returns a new array; input findings are not mutated.
 */
export function applyRuleSeverityOverrides(
  findings: Finding[],
  rules?: Record<string, string> | null
): Finding[] {
  if (!rules || typeof rules !== 'object') return findings;

  const overrides = new Map<string, Severity | 'off'>();
  for (const [ruleId, value] of Object.entries(rules)) {
    if (typeof value !== 'string') continue;
    const normalized = value.trim().toUpperCase();
    if (normalized === 'OFF') {
      overrides.set(ruleId.toUpperCase(), 'off');
    } else if (normalized in SEVERITY_LEVELS) {
      overrides.set(ruleId.toUpperCase(), normalized as Severity);
    }
  }
  if (overrides.size === 0) return findings;

  const result: Finding[] = [];
  for (const finding of findings) {
    const override = overrides.get(finding.ruleId.toUpperCase());
    if (override === 'off') continue;
    result.push(override ? { ...finding, severity: override } : finding);
  }
  return result;
}
