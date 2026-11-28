import { parseAndNormalizeSpec } from '../parser/index.js';
import { annotateFindingLocations } from '../parser/source-map.js';
import { collectCredentialHeaderNames, createHttpClient, isSafeMethod } from './http-client.js';
import { annotateOwaspCategories, getDynamicRules, getStaticRules } from '../rules/registry.js';
import type { Finding, InconclusiveOperation, RequestStats, Severity, SkippedRule } from '../rules/types.js';
import type { GuardrailConfig } from '../config/loader.js';
import { applyRuleSeverityOverrides } from './severity-overrides.js';
import {
  applySuppressions,
  isDynamicRuleDisabled,
  isOperationExcludedByConfig,
  matchesEndpointPattern,
  scopeSpecForDynamicRule,
  type SuppressionSummary,
} from './suppression.js';
import { applyBaselineToReport, resolveBaseline, type Baseline, type BaselineReport } from './baseline.js';

export interface AuditOptions {
  specPathOrUrl: string;
  targetUrl?: string;
  staticOnly?: boolean;
  dynamicOnly?: boolean;
  timeout?: number;
  customHeaders?: Record<string, string>;
  /** Allow POST/PUT/PATCH/DELETE dynamic probes. Defaults to false (safe mode). */
  allowDestructive?: boolean;
  /** Path parameter values keyed by name. Merged over `config.pathParams`. */
  pathParams?: Record<string, string>;
  /** Headers of a second identity for BOLA probes (DY-005). Merged over `config.secondaryHeaders`. */
  secondaryHeaders?: Record<string, string>;
  config?: GuardrailConfig;
  /**
   * Baseline to compare against: a loaded baseline, a file path, `null` to
   * disable it, or omitted to use `config.baseline` when set.
   */
  baseline?: Baseline | string | null;
}

/** What the dynamic analysis actually managed to exercise. */
export interface DynamicCoverage {
  /** Request statistics collected by the HTTP client across all dynamic rules. */
  requests: RequestStats;
  /** False when requests were sent but none got an HTTP response (target unreachable). */
  targetReachable: boolean;
  /** Operations whose probe could not reach a verdict (e.g. 404 on the sample URL). */
  inconclusive: InconclusiveOperation[];
  /** Dynamic rules that did not run at all (e.g. DY-005 without a secondary identity). */
  skippedRules: SkippedRule[];
}

/** A rule that crashed while running. Kept apart from findings: it is a scanner problem. */
export interface RuleExecutionError {
  ruleId: string;
  ruleName: string;
  category: 'static' | 'dynamic';
  message: string;
}

/** CLI exit codes: 0 = passed, 1 = findings at/above threshold, 2 = scanner error. */
export const EXIT_CODES = {
  PASSED: 0,
  FINDINGS: 1,
  SCANNER_ERROR: 2,
} as const;

export type ExitCode = (typeof EXIT_CODES)[keyof typeof EXIT_CODES];

export interface DynamicScope {
  /** 'safe' only sends GET/HEAD/OPTIONS; 'destructive' also sends state-changing methods. */
  mode: 'safe' | 'destructive';
  /** Operations excluded from dynamic probing because of safe mode. */
  skippedOperations: Array<{ method: string; path: string }>;
  /** Operations matched by `ignore.endpoints`: never probed by any dynamic rule. */
  excludedOperations: Array<{ method: string; path: string }>;
  /** Dynamic rules not run because config or the spec disables them. */
  disabledRules: string[];
}

export interface AuditSummary {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
  total: number;
}

export interface AuditReport {
  specTitle: string;
  specVersion: string;
  specSource: string;
  targetUrl?: string;
  startTime: string;
  endTime: string;
  durationMs: number;
  totalOperations: number;
  findings: Finding[];
  summary: AuditSummary;
  /** Present only when dynamic analysis ran. */
  dynamicScope?: DynamicScope;
  /** Findings removed from `findings`/`summary`, counted by suppression reason. */
  suppressed?: SuppressionSummary;
  /** Present only when a baseline was used. */
  baseline?: BaselineReport;
  /** Present only when dynamic analysis ran. */
  coverage?: DynamicCoverage;
  /** Rules that failed to execute. Non-empty means the audit is incomplete. */
  errors: RuleExecutionError[];
}

export async function runAudit(options: AuditOptions): Promise<AuditReport> {
  const startTime = Date.now();
  const startDate = new Date().toISOString();

  // 1. Parse and normalize specification
  const spec = await parseAndNormalizeSpec(options.specPathOrUrl);
  // Resolved up front so a missing baseline file fails before any probe is sent
  const baseline = resolveBaseline(options.baseline, options.config?.baseline);

  const findings: Finding[] = [];
  const errors: RuleExecutionError[] = [];

  // 2. Static Analysis
  if (!options.dynamicOnly) {
    const staticRules = getStaticRules();
    for (const rule of staticRules) {
      try {
        const ruleFindings = await rule.run({
          spec,
          specPath: options.specPathOrUrl,
        });
        findings.push(...ruleFindings);
      } catch (err: any) {
        errors.push({
          ruleId: rule.id,
          ruleName: rule.name,
          category: 'static',
          message: err?.message || String(err),
        });
      }
    }
  }

  // 3. Dynamic Analysis
  const mergedHeaders = {
    ...options.config?.customHeaders,
    ...options.customHeaders,
  };
  const effectiveTimeout = options.timeout ?? options.config?.timeout ?? 5000;
  const targetUrl = options.targetUrl ?? options.config?.targetUrl ?? spec.servers[0];

  const allowDestructive = options.allowDestructive ?? options.config?.allowDestructive ?? false;
  let dynamicScope: DynamicScope | undefined;
  let coverage: DynamicCoverage | undefined;
  const inconclusive: InconclusiveOperation[] = [];
  const pathParams = { ...options.config?.pathParams, ...options.pathParams };
  const secondaryHeaders = { ...options.config?.secondaryHeaders, ...options.secondaryHeaders };
  const skippedRules: SkippedRule[] = [];

  if (!options.staticOnly && targetUrl) {
    const client = createHttpClient({
      baseUrl: targetUrl,
      timeout: effectiveTimeout,
      customHeaders: mergedHeaders,
      // Identity B's header names are credentials too: they replace A's on BOLA probes
      credentialHeaderNames: collectCredentialHeaderNames(spec.securitySchemes, [
        ...(options.config?.credentialHeaders ?? []),
        ...Object.keys(secondaryHeaders),
      ]),
      allowDestructive,
    });

    dynamicScope = {
      mode: allowDestructive ? 'destructive' : 'safe',
      skippedOperations: allowDestructive
        ? []
        : spec.operations
            .filter((op) => !isSafeMethod(op.method))
            .map((op) => ({ method: op.method.toUpperCase(), path: op.path })),
      excludedOperations: spec.operations
        .filter((op) => isOperationExcludedByConfig(op, options.config))
        .map((op) => ({ method: op.method.toUpperCase(), path: op.path })),
      disabledRules: [],
    };

    const dynamicRules = getDynamicRules();
    for (const rule of dynamicRules) {
      // Disabled rules send no request; ignored endpoints are removed from what the rule sees
      if (isDynamicRuleDisabled(rule.id, spec, options.config)) {
        dynamicScope.disabledRules.push(rule.id);
        continue;
      }
      try {
        const ruleFindings = await rule.run({
          spec: scopeSpecForDynamicRule(spec, rule.id, options.config),
          targetUrl,
          client,
          customHeaders: mergedHeaders,
          timeout: effectiveTimeout,
          pathParams,
          reportInconclusive: (entry) => inconclusive.push(entry),
          secondaryHeaders,
          reportRuleSkipped: (entry) => skippedRules.push(entry),
        });
        findings.push(...ruleFindings);
      } catch (err: any) {
        errors.push({
          ruleId: rule.id,
          ruleName: rule.name,
          category: 'dynamic',
          message: err?.message || String(err),
        });
      }
    }

    const requests = client.getStats();
    coverage = {
      requests,
      targetReachable: requests.sent === 0 || requests.responded > 0,
      inconclusive,
      skippedRules,
    };
  }

  annotateFindingLocations(findings, options.specPathOrUrl);
  annotateOwaspCategories(findings);

  // Apply per-rule severity overrides, then drop findings suppressed by config or
  // inline x-guardrail-ignore (see severity-overrides.ts and suppression.ts)
  const { kept: activeFindings, suppressed } = applySuppressions(
    applyRuleSeverityOverrides(findings, options.config?.rules),
    spec,
    options.config
  );
  if (coverage) {
    // Inconclusive probes honour the same config ignores as findings
    const ignoredRules = new Set(options.config?.ignore?.rules ?? []);
    const ignoredEndpoints = options.config?.ignore?.endpoints ?? [];
    coverage.inconclusive = coverage.inconclusive.filter(
      (i) =>
        !ignoredRules.has(i.ruleId) &&
        !ignoredEndpoints.some((pattern) => matchesEndpointPattern(pattern, i.path, i.method))
    );
    coverage.skippedRules = coverage.skippedRules.filter((s) => !ignoredRules.has(s.ruleId));
  }

  // 4. Calculate summary metrics
  const summary: AuditSummary = {
    critical: activeFindings.filter((f) => f.severity === 'CRITICAL').length,
    high: activeFindings.filter((f) => f.severity === 'HIGH').length,
    medium: activeFindings.filter((f) => f.severity === 'MEDIUM').length,
    low: activeFindings.filter((f) => f.severity === 'LOW').length,
    info: activeFindings.filter((f) => f.severity === 'INFO').length,
    total: activeFindings.length,
  };

  const endTime = Date.now();

  const report: AuditReport = {
    specTitle: spec.title,
    specVersion: spec.version,
    specSource: options.specPathOrUrl,
    targetUrl: !options.staticOnly ? targetUrl : undefined,
    startTime: startDate,
    endTime: new Date().toISOString(),
    durationMs: endTime - startTime,
    totalOperations: spec.operations.length,
    findings: activeFindings,
    summary,
    dynamicScope,
    suppressed,
    coverage,
    errors,
  };

  // Findings already recorded in the baseline do not count (see baseline.ts)
  return baseline ? applyBaselineToReport(report, baseline.baseline, baseline.file) : report;
}

export function shouldFailAudit(
  summary: AuditSummary,
  failThreshold: Severity = 'CRITICAL'
): boolean {
  switch (failThreshold) {
    case 'CRITICAL':
      return summary.critical > 0;
    case 'HIGH':
      return summary.critical > 0 || summary.high > 0;
    case 'MEDIUM':
      return summary.critical > 0 || summary.high > 0 || summary.medium > 0;
    case 'LOW':
      return summary.critical > 0 || summary.high > 0 || summary.medium > 0 || summary.low > 0;
    case 'INFO':
      return summary.total > 0;
    default:
      return summary.critical > 0;
  }
}

/**
 * Reasons why the audit result cannot be trusted as complete (rule crashes,
 * unreachable target). Empty when the scan ran fully.
 */
export function getScannerProblems(report: Pick<AuditReport, 'errors' | 'coverage'>): string[] {
  const problems: string[] = [];
  for (const e of report.errors ?? []) {
    problems.push(`Rule ${e.ruleId} (${e.ruleName}) failed: ${e.message}`);
  }
  if (report.coverage && !report.coverage.targetReachable) {
    const { sent, networkErrors } = report.coverage.requests;
    problems.push(
      `Target unreachable: all ${sent} dynamic request(s) failed at network level (${networkErrors} network error(s)).`
    );
  }
  return problems;
}

/**
 * Decides the CLI exit code. A scanner error (2) takes precedence over findings (1),
 * because an incomplete scan cannot be reported as a reliable pass or fail.
 */
export function determineExitCode(
  report: Pick<AuditReport, 'summary' | 'errors' | 'coverage'>,
  failThreshold: Severity = 'CRITICAL'
): ExitCode {
  if (getScannerProblems(report).length > 0) return EXIT_CODES.SCANNER_ERROR;
  if (shouldFailAudit(report.summary, failThreshold)) return EXIT_CODES.FINDINGS;
  return EXIT_CODES.PASSED;
}
