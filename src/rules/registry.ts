import { OWASP_API_TOP10_2023 } from './types.js';
import type { DynamicRule, Finding, OwaspApiCategory, StaticRule } from './types.js';
import { missingAuthRule } from './static/missing-auth.js';
import { strictValidationRule } from './static/strict-validation.js';
import { unprotectedEndpointsRule } from './static/unprotected-endpoints.js';
import { insecureTransportRule } from './static/insecure-transport.js';
import { weakAuthFlowsRule } from './static/weak-auth-flows.js';
import { ssrfParametersRule } from './static/ssrf-parameters.js';
import { secretsInExamplesRule } from './static/secrets-in-examples.js';
import { unauthenticatedProbeRule } from './dynamic/unauthenticated-probe.js';
import { securityHeadersRule } from './dynamic/security-headers.js';
import { corsMisconfigRule } from './dynamic/cors-misconfig.js';
import { payloadFuzzingRule } from './dynamic/payload-fuzzing.js';
import { bolaProbeRule } from './dynamic/bola-probe.js';
import { undocumentedResponsePropertiesRule } from './dynamic/undocumented-response-properties.js';
import { verboseErrorsRule } from './dynamic/verbose-errors.js';
import { undocumentedMethodsRule } from './dynamic/undocumented-methods.js';

export const STATIC_RULES: StaticRule[] = [
  missingAuthRule,
  strictValidationRule,
  unprotectedEndpointsRule,
  insecureTransportRule,
  weakAuthFlowsRule,
  ssrfParametersRule,
  secretsInExamplesRule,
];

export const DYNAMIC_RULES: DynamicRule[] = [
  unauthenticatedProbeRule,
  securityHeadersRule,
  corsMisconfigRule,
  payloadFuzzingRule,
  bolaProbeRule,
  undocumentedResponsePropertiesRule,
  verboseErrorsRule,
  undocumentedMethodsRule,
];

export function getStaticRules(): StaticRule[] {
  return [...STATIC_RULES];
}

export function getDynamicRules(): DynamicRule[] {
  return [...DYNAMIC_RULES];
}

export function findRuleById(id: string): StaticRule | DynamicRule | undefined {
  return [...STATIC_RULES, ...DYNAMIC_RULES].find((r) => r.id === id);
}

/** OWASP API Security Top 10 (2023) categories of a rule (empty for unknown rule IDs). */
export function owaspCategoriesFor(ruleId: string): OwaspApiCategory[] {
  return [...(findRuleById(ruleId)?.owasp ?? [])];
}

/** The finding's OWASP categories: the ones set by the runner, or a registry lookup. */
export function findingOwaspCategories(finding: Finding): OwaspApiCategory[] {
  return finding.owasp ?? owaspCategoriesFor(finding.ruleId);
}

/** Human-readable category, e.g. `API2:2023 Broken Authentication`. */
export function formatOwaspCategory(category: OwaspApiCategory): string {
  return `${category} ${OWASP_API_TOP10_2023[category]}`;
}

/** Sets `finding.owasp` (in place) from the rule registry on every finding. Returns the same array. */
export function annotateOwaspCategories(findings: Finding[]): Finding[] {
  for (const finding of findings) {
    finding.owasp = owaspCategoriesFor(finding.ruleId);
  }
  return findings;
}
