import type { Finding, NormalizedApiSpec } from '../rules/types.js';
import type { GuardrailConfig } from '../config/loader.js';

/** OpenAPI extension used to suppress findings inline in the specification. */
export const INLINE_IGNORE_EXTENSION = 'x-guardrail-ignore';

export type SuppressionReason = 'configRule' | 'configEndpoint' | 'inline' | 'baseline';

export interface SuppressionCounts {
  configRule: number;
  configEndpoint: number;
  inline: number;
  baseline: number;
}

export interface SuppressionSummary {
  /** Total number of findings removed from the active set, for any reason. */
  total: number;
  /** Each suppressed finding is counted once, under the first reason that matched. */
  byReason: SuppressionCounts;
}

export function emptySuppressionSummary(): SuppressionSummary {
  return { total: 0, byReason: { configRule: 0, configEndpoint: 0, inline: 0, baseline: 0 } };
}

const globCache = new Map<string, RegExp>();

function escapeRegExp(char: string): string {
  return /[.+^${}()|[\]\\]/.test(char) ? `\\${char}` : char;
}

/**
 * Compiles a path glob into an anchored RegExp.
 *  - `*` matches any characters inside a single path segment.
 *  - `**` matches any number of segments (`/admin/**` also matches `/admin`).
 *  - `?` matches one character inside a segment.
 * Everything else, including OpenAPI templates such as `{id}`, is literal.
 */
export function compilePathGlob(glob: string): RegExp {
  const cached = globCache.get(glob);
  if (cached) return cached;

  let source = '';
  let i = 0;
  while (i < glob.length) {
    if (glob.startsWith('/**', i) && (i + 3 === glob.length || glob[i + 3] === '/')) {
      // "/**" followed by end or "/": zero or more whole segments.
      source += '(?:/.*)?';
      i += 3;
    } else if (glob.startsWith('**', i)) {
      source += '.*';
      i += 2;
    } else if (glob[i] === '*') {
      source += '[^/]*';
      i += 1;
    } else if (glob[i] === '?') {
      source += '[^/]';
      i += 1;
    } else {
      source += escapeRegExp(glob[i]);
      i += 1;
    }
  }

  const regex = new RegExp(`^${source}$`);
  globCache.set(glob, regex);
  return regex;
}

function normalizePath(p: string): string {
  return p.length > 1 && p.endsWith('/') ? p.slice(0, -1) : p;
}

/**
 * Matches an `ignore.endpoints` entry against a finding location.
 * Patterns are either an exact path (`/health`), a glob (`/admin/**`,
 * `/v1/*\/health`) or either of them prefixed with an HTTP method
 * (`DELETE /users/*`). A method-prefixed pattern never matches findings
 * that have no method.
 */
export function matchesEndpointPattern(pattern: string, path: string, method?: string): boolean {
  let pathPattern = pattern.trim();
  const methodPrefix = /^([A-Za-z]+)\s+(\S.*)$/.exec(pathPattern);
  if (methodPrefix) {
    if (!method || methodPrefix[1].toUpperCase() !== method.toUpperCase()) {
      return false;
    }
    pathPattern = methodPrefix[2].trim();
  }

  const target = normalizePath(path);
  const normalizedPattern = normalizePath(pathPattern);

  if (!/[*?]/.test(normalizedPattern)) {
    return target === normalizedPattern;
  }
  return compilePathGlob(normalizedPattern).test(target);
}

/** Interprets an `x-guardrail-ignore` value: `true` ignores everything, an array lists rule IDs. */
function inlineIgnores(value: unknown, ruleId: string): boolean {
  if (value === true) return true;
  if (Array.isArray(value)) return value.some((id) => id === ruleId);
  return false;
}

function getPathItem(spec: NormalizedApiSpec, path: string): any {
  const deref = (spec.dereferenced as any)?.paths?.[path];
  if (deref && typeof deref === 'object') return deref;
  return (spec.raw as any)?.paths?.[path];
}

/**
 * Whether the finding is suppressed by an `x-guardrail-ignore` extension at
 * the operation, path item or document root level. Findings without a path
 * only honour the root-level extension.
 */
export function isInlineSuppressed(finding: Finding, spec: NormalizedApiSpec): boolean {
  const root = (spec.raw as any)?.[INLINE_IGNORE_EXTENSION] ?? (spec.dereferenced as any)?.[INLINE_IGNORE_EXTENSION];
  if (inlineIgnores(root, finding.ruleId)) return true;
  if (!finding.path) return false;

  const pathItem = getPathItem(spec, finding.path);
  if (pathItem && inlineIgnores(pathItem[INLINE_IGNORE_EXTENSION], finding.ruleId)) return true;

  if (finding.method) {
    const method = finding.method.toLowerCase();
    const op = spec.operations.find((o) => o.path === finding.path && o.method === method);
    const rawOp = op?.rawOperation ?? pathItem?.[method];
    if (rawOp && inlineIgnores(rawOp[INLINE_IGNORE_EXTENSION], finding.ruleId)) return true;
  }
  return false;
}

/** Returns the first config/inline reason that suppresses the finding, if any. */
export function getSuppressionReason(
  finding: Finding,
  spec: NormalizedApiSpec | undefined,
  config: GuardrailConfig | undefined
): SuppressionReason | undefined {
  if (config?.ignore?.rules?.includes(finding.ruleId)) return 'configRule';

  const endpoints = config?.ignore?.endpoints ?? [];
  if (finding.path && endpoints.some((p) => matchesEndpointPattern(p, finding.path!, finding.method))) {
    return 'configEndpoint';
  }

  if (spec && isInlineSuppressed(finding, spec)) return 'inline';
  return undefined;
}

/**
 * Removes findings suppressed by config (`ignore.rules`, `ignore.endpoints`)
 * or by the inline `x-guardrail-ignore` extension, and counts them by reason.
 */
export function applySuppressions(
  findings: Finding[],
  spec: NormalizedApiSpec | undefined,
  config: GuardrailConfig | undefined
): { kept: Finding[]; suppressed: SuppressionSummary } {
  const suppressed = emptySuppressionSummary();
  const kept: Finding[] = [];

  for (const finding of findings) {
    const reason = getSuppressionReason(finding, spec, config);
    if (reason) {
      suppressed.byReason[reason] += 1;
      suppressed.total += 1;
    } else {
      kept.push(finding);
    }
  }

  return { kept, suppressed };
}

/**
 * Whether a dynamic rule is disabled by config (`ignore.rules`, `rules: { ID: "off" }`) or by
 * a document-level `x-guardrail-ignore`. Disabled rules are not run at all: no request is sent.
 */
export function isDynamicRuleDisabled(
  ruleId: string,
  spec: NormalizedApiSpec,
  config?: GuardrailConfig | null
): boolean {
  const id = ruleId.toUpperCase();
  if ((config?.ignore?.rules ?? []).some((r) => r.toUpperCase() === id)) return true;
  const override = Object.entries(config?.rules ?? {}).find(([key]) => key.toUpperCase() === id)?.[1];
  if (typeof override === 'string' && override.toLowerCase() === 'off') return true;
  const root = (spec.raw as any)?.[INLINE_IGNORE_EXTENSION] ?? (spec.dereferenced as any)?.[INLINE_IGNORE_EXTENSION];
  return inlineIgnores(root, ruleId);
}

/** Operations matched by `ignore.endpoints`: they are never probed by any dynamic rule. */
export function isOperationExcludedByConfig(
  op: { path: string; method: string },
  config?: GuardrailConfig | null
): boolean {
  return (config?.ignore?.endpoints ?? []).some((pattern) =>
    matchesEndpointPattern(pattern, op.path, op.method.toUpperCase())
  );
}

/**
 * The view of the spec a dynamic rule is allowed to probe. Ignoring an endpoint must also
 * stop the requests, not just hide the findings: a `GET` that resets a database (it
 * happens, e.g. VAmPI's `/createdb`) would otherwise still be called in safe mode.
 * Excludes operations matched by `ignore.endpoints` and operations or path items whose
 * `x-guardrail-ignore` covers this rule.
 */
export function scopeSpecForDynamicRule(
  spec: NormalizedApiSpec,
  ruleId: string,
  config?: GuardrailConfig | null
): NormalizedApiSpec {
  const operations = spec.operations.filter((op) => {
    if (isOperationExcludedByConfig(op, config)) return false;
    const probe = { ruleId, path: op.path, method: op.method.toUpperCase() } as Finding;
    return !isInlineSuppressed(probe, spec);
  });
  return operations.length === spec.operations.length ? spec : { ...spec, operations };
}
