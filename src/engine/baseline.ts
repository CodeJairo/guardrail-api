import fs from 'node:fs';
import path from 'node:path';
import type { Finding } from '../rules/types.js';
import { fingerprintFinding } from './fingerprint.js';
import { emptySuppressionSummary } from './suppression.js';
import type { AuditReport, AuditSummary } from './runner.js';

export const DEFAULT_BASELINE_FILENAME = '.guardrail-baseline.json';

export interface BaselineEntry {
  fingerprint: string;
  ruleId: string;
  method?: string;
  path?: string;
  title: string;
}

export interface Baseline {
  version: 1;
  generatedAt: string;
  findings: BaselineEntry[];
}

/** Baseline information attached to an audit report when a baseline was used. */
export interface BaselineReport {
  /** Baseline file the findings were compared against, when loaded from disk. */
  file?: string;
  /** Findings present in the baseline: kept for visibility, excluded from summary and --fail-on. */
  findings: Finding[];
  /** Baseline entries that no longer match any current finding (fixed or no longer detected). */
  stale: BaselineEntry[];
}

export function resolveBaselinePath(file?: string): string {
  const target = file || DEFAULT_BASELINE_FILENAME;
  return path.isAbsolute(target) ? target : path.resolve(process.cwd(), target);
}

function compareEntries(a: BaselineEntry, b: BaselineEntry): number {
  const keys: Array<keyof BaselineEntry> = ['ruleId', 'path', 'method', 'title', 'fingerprint'];
  for (const key of keys) {
    const cmp = (a[key] ?? '').localeCompare(b[key] ?? '');
    if (cmp !== 0) return cmp;
  }
  return 0;
}

/** Builds a baseline from findings: deduplicated by fingerprint and sorted for stable diffs. */
export function createBaseline(findings: Finding[], generatedAt = new Date().toISOString()): Baseline {
  const byFingerprint = new Map<string, BaselineEntry>();
  for (const finding of findings) {
    const fingerprint = fingerprintFinding(finding);
    if (byFingerprint.has(fingerprint)) continue;
    byFingerprint.set(fingerprint, {
      fingerprint,
      ruleId: finding.ruleId,
      ...(finding.method ? { method: finding.method.toUpperCase() } : {}),
      ...(finding.path ? { path: finding.path } : {}),
      title: finding.title,
    });
  }
  return { version: 1, generatedAt, findings: [...byFingerprint.values()].sort(compareEntries) };
}

export function parseBaseline(content: string, source = 'baseline'): Baseline {
  let parsed: any;
  try {
    parsed = JSON.parse(content);
  } catch (err: any) {
    throw new Error(`Failed to parse baseline file (${source}): ${err.message || err}`);
  }
  if (!parsed || parsed.version !== 1 || !Array.isArray(parsed.findings)) {
    throw new Error(`Invalid baseline file (${source}): expected { "version": 1, "findings": [...] }`);
  }
  const findings = parsed.findings.filter(
    (e: any) => e && typeof e.fingerprint === 'string'
  ) as BaselineEntry[];
  return { version: 1, generatedAt: String(parsed.generatedAt ?? ''), findings };
}

/** Loads a baseline file. Returns null when it does not exist and `optional` is set. */
export function loadBaseline(file?: string, options: { optional?: boolean } = {}): Baseline | null {
  const resolved = resolveBaselinePath(file);
  if (!fs.existsSync(resolved)) {
    if (options.optional) return null;
    throw new Error(
      `Baseline file not found at: ${resolved}. Create it with --update-baseline.`
    );
  }
  return parseBaseline(fs.readFileSync(resolved, 'utf-8'), resolved);
}

export function writeBaseline(baseline: Baseline, file?: string): string {
  const resolved = resolveBaselinePath(file);
  fs.mkdirSync(path.dirname(resolved), { recursive: true });
  fs.writeFileSync(resolved, JSON.stringify(baseline, null, 2) + '\n', 'utf-8');
  return resolved;
}

/** Splits findings into new (active) ones and those already recorded in the baseline. */
export function partitionByBaseline(
  findings: Finding[],
  baseline: Baseline
): { active: Finding[]; baselined: Finding[]; stale: BaselineEntry[] } {
  const known = new Set(baseline.findings.map((e) => e.fingerprint));
  const seen = new Set<string>();
  const active: Finding[] = [];
  const baselined: Finding[] = [];

  for (const finding of findings) {
    const fingerprint = fingerprintFinding(finding);
    seen.add(fingerprint);
    if (known.has(fingerprint)) {
      baselined.push(finding);
    } else {
      active.push(finding);
    }
  }

  const stale = baseline.findings.filter((e) => !seen.has(e.fingerprint));
  return { active, baselined, stale };
}

function summarize(findings: Finding[]): AuditSummary {
  const count = (s: Finding['severity']) => findings.filter((f) => f.severity === s).length;
  return {
    critical: count('CRITICAL'),
    high: count('HIGH'),
    medium: count('MEDIUM'),
    low: count('LOW'),
    info: count('INFO'),
    total: findings.length,
  };
}

/**
 * Moves findings recorded in the baseline out of `report.findings` into
 * `report.baseline.findings`, recomputing the summary (which drives --fail-on)
 * and the baseline suppression count.
 */
export function applyBaselineToReport(
  report: AuditReport,
  baseline: Baseline,
  file?: string
): AuditReport {
  // Re-partition everything, including findings already baselined by a previous pass.
  const all = [...report.findings, ...(report.baseline?.findings ?? [])];
  const { active, baselined, stale } = partitionByBaseline(all, baseline);
  const base = report.suppressed ?? emptySuppressionSummary();
  const byReason = { ...base.byReason, baseline: baselined.length };
  const total = byReason.configRule + byReason.configEndpoint + byReason.inline + byReason.baseline;

  return {
    ...report,
    findings: active,
    summary: summarize(active),
    suppressed: { total, byReason },
    baseline: { ...(file ? { file } : {}), findings: baselined, stale },
  };
}

/**
 * Rebuilds the baseline from every non-suppressed finding of the report
 * (active and already baselined), writes it to `file` (default
 * `.guardrail-baseline.json`) and returns the report re-evaluated against it.
 */
export function updateBaselineFromReport(report: AuditReport, file?: string): AuditReport {
  const all = [...report.findings, ...(report.baseline?.findings ?? [])];
  const baseline = createBaseline(all);
  const written = writeBaseline(baseline, file);
  return applyBaselineToReport(report, baseline, written);
}

/**
 * Resolves the baseline to use for an audit: an explicit object, a path to
 * load, `null` to disable it, or `undefined` to fall back to `config.baseline`.
 */
export function resolveBaseline(
  option: Baseline | string | null | undefined,
  configPath: string | undefined
): { baseline: Baseline; file?: string } | null {
  if (option === null) return null;
  if (typeof option === 'object') return { baseline: option };
  const file = option ?? configPath;
  if (!file) return null;
  const resolved = resolveBaselinePath(file);
  return { baseline: loadBaseline(resolved)!, file: resolved };
}
