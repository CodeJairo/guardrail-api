import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { getScannerProblems, type AuditReport } from '../engine/runner.js';
import { fingerprintFinding } from '../engine/fingerprint.js';
import { findRuleById, findingOwaspCategories, formatOwaspCategory } from '../rules/registry.js';
import { SEVERITY_LEVELS } from '../rules/types.js';
import type { Finding, OwaspApiCategory, Severity } from '../rules/types.js';

export const SARIF_SCHEMA_URI =
  'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json';
export const TOOL_INFORMATION_URI = 'https://github.com/CodeJairo/guardrail-api';
/** Key used in `partialFingerprints`; bump the version if the hash inputs change. */
export const FINGERPRINT_KEY = 'guardrailFingerprint/v1';
const SRCROOT = '%SRCROOT%';

/**
 * GitHub Code Scanning derives the displayed severity from the rule's
 * `properties["security-severity"]` (a CVSS-like 0.0-10.0 score):
 *   > 9.0 Critical, 7.0-8.9 High, 4.0-6.9 Medium, 0.1-3.9 Low.
 */
export const SECURITY_SEVERITY_SCORES: Record<Severity, string> = {
  CRITICAL: '9.5',
  HIGH: '8.0',
  MEDIUM: '5.5',
  LOW: '3.0',
  INFO: '1.0',
};

/** Per-rule SARIF metadata: CWE tag(s) and detection precision. */
const RULE_METADATA: Record<string, { cwe?: string | string[]; precision: 'very-high' | 'high' | 'medium' | 'low' }> = {
  'ST-001': { cwe: '306', precision: 'high' },
  'ST-002': { cwe: '20', precision: 'medium' },
  'ST-003': { cwe: '285', precision: 'medium' },
  'ST-004': { cwe: ['319', '598'], precision: 'high' },
  'ST-005': { cwe: ['1390', '522'], precision: 'very-high' },
  'ST-006': { cwe: '918', precision: 'medium' },
  'ST-007': { cwe: '798', precision: 'medium' },
  'DY-001': { cwe: '306', precision: 'high' },
  'DY-002': { cwe: '693', precision: 'high' },
  'DY-003': { cwe: '942', precision: 'high' },
  'DY-004': { cwe: '20', precision: 'medium' },
  'DY-005': { cwe: '639', precision: 'medium' },
  'DY-006': { cwe: '213', precision: 'medium' },
  'DY-007': { cwe: '209', precision: 'high' },
  'DY-008': { cwe: '749', precision: 'medium' },
};

export interface SarifOptions {
  /** Directory URIs are made relative to (the repository root). Defaults to process.cwd(). */
  srcRoot?: string;
}

export function severityToSarifLevel(severity: Severity): 'error' | 'warning' | 'note' | 'none' {
  switch (severity) {
    case 'CRITICAL':
    case 'HIGH':
      return 'error';
    case 'MEDIUM':
      return 'warning';
    case 'LOW':
    case 'INFO':
      return 'note';
    default:
      return 'warning';
  }
}

/** Anchor in the README rule catalog, e.g. https://github.com/CodeJairo/guardrail-api#st-001 */
export function ruleHelpUri(ruleId: string): string {
  return `${TOOL_INFORMATION_URI}#${ruleId.toLowerCase()}`;
}

let cachedVersion: string | undefined;
function getToolVersion(): string {
  if (cachedVersion === undefined) {
    let version = '0.0.0';
    try {
      // Resolves to the package root from both src/reporter and dist/reporter.
      const pkg = JSON.parse(fs.readFileSync(new URL('../../package.json', import.meta.url), 'utf8'));
      if (typeof pkg.version === 'string') version = pkg.version;
    } catch {
      // Keep the fallback version.
    }
    cachedVersion = version;
  }
  return cachedVersion;
}

/**
 * Builds the artifact location. Local files become repo-relative URIs against
 * %SRCROOT%; remote specs (and files outside srcRoot) keep an absolute URI.
 */
function toArtifactLocation(specSource: string, srcRoot: string): { uri: string; uriBaseId?: string } {
  if (/^https?:\/\//i.test(specSource)) {
    return { uri: specSource };
  }
  const absolute = path.resolve(srcRoot, specSource);
  const relative = path.relative(srcRoot, absolute);
  if (!relative || relative.startsWith('..') || path.isAbsolute(relative)) {
    return { uri: pathToFileURL(absolute).href };
  }
  return { uri: relative.split(path.sep).map(encodeURIComponent).join('/'), uriBaseId: SRCROOT };
}

/** SARIF rule tag for an OWASP API Top 10 category: `API2:2023` -> `owasp-api-2023/API2`. */
export function owaspSarifTag(category: OwaspApiCategory): string {
  const [id, year] = category.split(':');
  return `owasp-api-${year}/${id}`;
}

function toSarifRuleName(text: string): string {
  return text
    .split(/[^a-zA-Z0-9]+/)
    .filter(Boolean)
    .map((w) => w[0].toUpperCase() + w.slice(1))
    .join('');
}

interface SarifNotification {
  level: 'error' | 'warning';
  message: { text: string };
  descriptor?: { id: string };
  associatedRule?: { id: string; index?: number };
  properties?: Record<string, unknown>;
}

function ruleReference(ruleId: string, ruleIndex: Map<string, number>) {
  const index = ruleIndex.get(ruleId);
  return {
    descriptor: { id: ruleId },
    associatedRule: index === undefined ? { id: ruleId } : { id: ruleId, index },
  };
}

/**
 * Scanner problems as SARIF tool execution notifications: rule crashes and an
 * unreachable target are errors (the scan is incomplete); partial network failures
 * and inconclusive probes are warnings (results may be incomplete).
 */
export function buildToolExecutionNotifications(
  report: Pick<AuditReport, 'errors' | 'coverage'>,
  ruleIndex: Map<string, number> = new Map()
): SarifNotification[] {
  const notifications: SarifNotification[] = [];

  for (const e of report.errors ?? []) {
    notifications.push({
      level: 'error',
      message: { text: `Rule ${e.ruleId} (${e.ruleName}) failed: ${e.message}` },
      ...ruleReference(e.ruleId, ruleIndex),
      properties: { category: e.category },
    });
  }

  const coverage = report.coverage;
  if (coverage) {
    const { sent, networkErrors, timeouts } = coverage.requests;
    if (!coverage.targetReachable) {
      notifications.push({
        level: 'error',
        message: {
          text: `Target unreachable: all ${sent} dynamic request(s) failed at network level (${networkErrors} network error(s)). Dynamic results are not meaningful.`,
        },
        properties: { requests: coverage.requests },
      });
    } else if (networkErrors > 0) {
      notifications.push({
        level: 'warning',
        message: {
          text: `${networkErrors} of ${sent} dynamic request(s) failed at network level (${timeouts} timeout(s)).`,
        },
        properties: { requests: coverage.requests },
      });
    }

    for (const entry of coverage.inconclusive) {
      notifications.push({
        level: 'warning',
        message: {
          text: `${entry.ruleId} inconclusive for ${entry.method} ${entry.path}: ${entry.reason}.`,
        },
        ...ruleReference(entry.ruleId, ruleIndex),
        properties: {
          method: entry.method,
          path: entry.path,
          reason: entry.reason,
          ...(entry.statusCode !== undefined ? { statusCode: entry.statusCode } : {}),
        },
      });
    }
  }

  return notifications;
}

export function generateSarifReport(report: AuditReport, options: SarifOptions = {}): string {
  const srcRoot = path.resolve(options.srcRoot ?? process.cwd());
  const artifactLocation = toArtifactLocation(report.specSource, srcRoot);

  // One rule descriptor per ruleId. The security-severity is the highest of the
  // rule's default severity and every severity observed in this run.
  const ruleSeverity = new Map<string, Severity>();
  const ruleFirstFinding = new Map<string, Finding>();
  for (const finding of report.findings) {
    if (!ruleFirstFinding.has(finding.ruleId)) {
      ruleFirstFinding.set(finding.ruleId, finding);
      const def = findRuleById(finding.ruleId);
      ruleSeverity.set(finding.ruleId, def?.defaultSeverity ?? finding.severity);
    }
    const current = ruleSeverity.get(finding.ruleId)!;
    if (SEVERITY_LEVELS[finding.severity] > SEVERITY_LEVELS[current]) {
      ruleSeverity.set(finding.ruleId, finding.severity);
    }
  }

  const ruleIds = Array.from(ruleFirstFinding.keys());
  const ruleIndex = new Map(ruleIds.map((id, i) => [id, i]));

  const sarifRules = ruleIds.map((id) => {
    const first = ruleFirstFinding.get(id)!;
    const def = findRuleById(id);
    const severity = ruleSeverity.get(id)!;
    const meta = RULE_METADATA[id];
    const tags = ['security', first.category === 'static' ? 'sast' : 'dast', 'openapi'];
    for (const cwe of [meta?.cwe ?? []].flat()) tags.push(`external/cwe/cwe-${cwe}`);
    const owasp = findingOwaspCategories(first);
    tags.push(...owasp.map(owaspSarifTag));
    const owaspText = owasp.length > 0 ? ` OWASP API Security Top 10 (2023): ${owasp.map(formatOwaspCategory).join('; ')}.` : '';
    const description = def?.description ?? first.title;

    return {
      id,
      name: toSarifRuleName(def?.name ?? first.title),
      shortDescription: { text: def?.name ?? first.title },
      fullDescription: { text: owaspText ? `${description}.${owaspText}` : description },
      helpUri: ruleHelpUri(id),
      help: {
        text: `${description}.${owaspText} See ${ruleHelpUri(id)}`,
      },
      defaultConfiguration: { level: severityToSarifLevel(severity) },
      properties: {
        'security-severity': SECURITY_SEVERITY_SCORES[severity],
        tags,
        precision: meta?.precision ?? 'medium',
      },
    };
  });

  const results = report.findings.map((finding: Finding) => {
    const logicalName = finding.path ? `${finding.method ? finding.method + ' ' : ''}${finding.path}` : 'root';
    const physicalLocation: Record<string, unknown> = { artifactLocation };
    if (finding.location) {
      physicalLocation.region = {
        startLine: finding.location.line,
        startColumn: finding.location.column,
      };
    }

    return {
      ruleId: finding.ruleId,
      ruleIndex: ruleIndex.get(finding.ruleId)!,
      level: severityToSarifLevel(finding.severity),
      message: {
        text: `[${finding.severity}] ${finding.title}: ${finding.message} Remediation: ${finding.remediation}`,
      },
      locations: [
        {
          physicalLocation,
          logicalLocations: [{ name: logicalName, kind: 'endpoint' }],
        },
      ],
      partialFingerprints: {
        [FINGERPRINT_KEY]: fingerprintFinding(finding),
      },
      properties: {
        category: finding.category,
        severity: finding.severity,
        remediation: finding.remediation,
        owasp: findingOwaspCategories(finding),
        details: finding.details,
      },
    };
  });

  const notifications = buildToolExecutionNotifications(report, ruleIndex);
  const toolVersion = getToolVersion();
  const run: Record<string, unknown> = {
    tool: {
      driver: {
        name: 'guardrail-api',
        version: toolVersion,
        semanticVersion: toolVersion,
        informationUri: TOOL_INFORMATION_URI,
        rules: sarifRules,
      },
    },
    invocations: [
      {
        // False when the scan is incomplete (rule crashes, unreachable target): see getScannerProblems
        executionSuccessful: getScannerProblems(report).length === 0,
        startTimeUtc: report.startTime,
        endTimeUtc: report.endTime,
        ...(notifications.length > 0 ? { toolExecutionNotifications: notifications } : {}),
      },
    ],
    results,
  };

  if (artifactLocation.uriBaseId) {
    // originalUriBaseIds URIs must be absolute and end with a slash.
    const rootUri = pathToFileURL(srcRoot).href;
    run.originalUriBaseIds = {
      [SRCROOT]: { uri: rootUri.endsWith('/') ? rootUri : `${rootUri}/` },
    };
  }

  const sarifObject = {
    $schema: SARIF_SCHEMA_URI,
    version: '2.1.0',
    runs: [run],
  };

  return JSON.stringify(sarifObject, null, 2);
}
