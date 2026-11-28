import type { AuditReport } from '../engine/runner.js';
import { findingOwaspCategories } from '../rules/registry.js';

export function generateJsonReport(report: AuditReport): string {
  // Reports assembled outside runAudit may lack `owasp`: fill it from the registry.
  const findings = report.findings.map((f) => ({ ...f, owasp: findingOwaspCategories(f) }));
  return JSON.stringify({ ...report, findings }, null, 2);
}
