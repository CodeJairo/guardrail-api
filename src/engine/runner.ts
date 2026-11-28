import { parseAndNormalizeSpec } from '../parser/index.js';
import { annotateFindingLocations } from '../parser/source-map.js';
import { collectCredentialHeaderNames, createHttpClient, isSafeMethod } from './http-client.js';
import { getDynamicRules, getStaticRules } from '../rules/registry.js';
import type { Finding, Severity } from '../rules/types.js';
import type { GuardrailConfig } from '../config/loader.js';
import { applyRuleSeverityOverrides } from './severity-overrides.js';
import { applySuppressions, type SuppressionSummary } from './suppression.js';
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
  config?: GuardrailConfig;
  /**
   * Baseline to compare against: a loaded baseline, a file path, `null` to
   * disable it, or omitted to use `config.baseline` when set.
   */
  baseline?: Baseline | string | null;
}

export interface DynamicScope {
  /** 'safe' only sends GET/HEAD/OPTIONS; 'destructive' also sends state-changing methods. */
  mode: 'safe' | 'destructive';
  /** Operations excluded from dynamic probing because of safe mode. */
  skippedOperations: Array<{ method: string; path: string }>;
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
}

export async function runAudit(options: AuditOptions): Promise<AuditReport> {
  const startTime = Date.now();
  const startDate = new Date().toISOString();

  // 1. Parse and normalize specification
  const spec = await parseAndNormalizeSpec(options.specPathOrUrl);
  // Resolved up front so a missing baseline file fails before any probe is sent
  const baseline = resolveBaseline(options.baseline, options.config?.baseline);

  const findings: Finding[] = [];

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
        findings.push({
          ruleId: rule.id,
          title: `Error Executing Static Rule ${rule.name}`,
          severity: 'INFO',
          category: 'static',
          message: `Internal rule execution error: ${err.message || err}`,
          remediation: 'Check specification validity or submit bug report.',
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

  if (!options.staticOnly && targetUrl) {
    const client = createHttpClient({
      baseUrl: targetUrl,
      timeout: effectiveTimeout,
      customHeaders: mergedHeaders,
      credentialHeaderNames: collectCredentialHeaderNames(
        spec.securitySchemes,
        options.config?.credentialHeaders
      ),
      allowDestructive,
    });

    dynamicScope = {
      mode: allowDestructive ? 'destructive' : 'safe',
      skippedOperations: allowDestructive
        ? []
        : spec.operations
            .filter((op) => !isSafeMethod(op.method))
            .map((op) => ({ method: op.method.toUpperCase(), path: op.path })),
    };

    const dynamicRules = getDynamicRules();
    for (const rule of dynamicRules) {
      try {
        const ruleFindings = await rule.run({
          spec,
          targetUrl,
          client,
          customHeaders: mergedHeaders,
          timeout: effectiveTimeout,
        });
        findings.push(...ruleFindings);
      } catch (err: any) {
        findings.push({
          ruleId: rule.id,
          title: `Error Executing Dynamic Rule ${rule.name}`,
          severity: 'INFO',
          category: 'dynamic',
          message: `Network or runtime probe error: ${err.message || err}`,
          remediation: 'Verify API accessibility and target URL configuration.',
        });
      }
    }
  }

  annotateFindingLocations(findings, options.specPathOrUrl);

  // Apply per-rule severity overrides, then drop findings suppressed by config or
  // inline x-guardrail-ignore (see severity-overrides.ts and suppression.ts)
  const { kept: activeFindings, suppressed } = applySuppressions(
    applyRuleSeverityOverrides(findings, options.config?.rules),
    spec,
    options.config
  );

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
