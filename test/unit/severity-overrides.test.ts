import path from 'node:path';
import { describe, it, expect } from 'vitest';
import { runAudit } from '../../src/engine/runner.js';
import { applyRuleSeverityOverrides } from '../../src/engine/severity-overrides.js';
import type { Finding } from '../../src/rules/types.js';

const base = (ruleId: string, severity: Finding['severity']): Finding => ({
  ruleId,
  title: 't',
  severity,
  category: 'static',
  message: 'm',
  remediation: 'r',
});

describe('Per-rule severity overrides', () => {
  it('overrides severity case-insensitively and drops rules set to off', () => {
    const findings = [base('ST-001', 'HIGH'), base('ST-002', 'MEDIUM'), base('DY-002', 'HIGH')];
    const result = applyRuleSeverityOverrides(findings, { 'st-001': 'low', 'ST-002': 'OFF', 'DY-002': 'Critical' });
    expect(result.map((f) => `${f.ruleId}:${f.severity}`)).toEqual(['ST-001:LOW', 'DY-002:CRITICAL']);
    // inputs are not mutated
    expect(findings[0].severity).toBe('HIGH');
  });

  it('ignores unknown values and missing config', () => {
    const findings = [base('ST-001', 'HIGH')];
    expect(applyRuleSeverityOverrides(findings, undefined)).toEqual(findings);
    expect(applyRuleSeverityOverrides(findings, { 'ST-001': 'bogus' })).toEqual(findings);
  });

  it('is applied by the runner before the summary is computed', async () => {
    const fixturePath = path.resolve(__dirname, '../fixtures/petstore-vulnerable.json');
    const baseline = await runAudit({ specPathOrUrl: fixturePath, staticOnly: true });
    const report = await runAudit({
      specPathOrUrl: fixturePath,
      staticOnly: true,
      config: { rules: { 'ST-002': 'off', 'ST-003': 'low' } },
    });

    expect(report.findings.some((f) => f.ruleId === 'ST-002')).toBe(false);
    const st003 = report.findings.filter((f) => f.ruleId === 'ST-003');
    expect(st003.length).toBeGreaterThan(0);
    expect(st003.every((f) => f.severity === 'LOW')).toBe(true);
    expect(report.summary.critical).toBe(0);
    expect(report.summary.low).toBe(st003.length);

    const st002Count = baseline.findings.filter((f) => f.ruleId === 'ST-002').length;
    expect(report.summary.total).toBe(baseline.summary.total - st002Count);
  });
});
