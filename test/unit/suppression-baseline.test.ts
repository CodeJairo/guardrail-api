import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { runAudit, shouldFailAudit } from '../../src/engine/runner.js';
import {
  applySuppressions,
  isInlineSuppressed,
  matchesEndpointPattern,
} from '../../src/engine/suppression.js';
import {
  createBaseline,
  loadBaseline,
  updateBaselineFromReport,
  writeBaseline,
} from '../../src/engine/baseline.js';
import { formatSuppressionLines } from '../../src/reporter/console.js';
import type { Finding, NormalizedApiSpec } from '../../src/rules/types.js';

const fixturePath = path.resolve(__dirname, '../fixtures/petstore-vulnerable.json');
const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardrail-suppression-'));

afterAll(() => {
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

function writeSpecVariant(name: string, mutate: (spec: any) => void): string {
  const spec = JSON.parse(fs.readFileSync(fixturePath, 'utf-8'));
  mutate(spec);
  const file = path.join(tmpDir, name);
  fs.writeFileSync(file, JSON.stringify(spec), 'utf-8');
  return file;
}

function finding(overrides: Partial<Finding>): Finding {
  return {
    ruleId: 'ST-001',
    title: 'Test finding',
    severity: 'HIGH',
    category: 'static',
    message: 'msg',
    remediation: 'fix',
    ...overrides,
  };
}

describe('matchesEndpointPattern', () => {
  it('matches exact paths only (no prefix matching)', () => {
    expect(matchesEndpointPattern('/health', '/health')).toBe(true);
    expect(matchesEndpointPattern('/health', '/health/')).toBe(true);
    // Regression: prefix matching used to suppress unrelated endpoints
    expect(matchesEndpointPattern('/health', '/healthcare-records')).toBe(false);
    expect(matchesEndpointPattern('/health', '/health/live')).toBe(false);
  });

  it('treats OpenAPI path templates literally', () => {
    expect(matchesEndpointPattern('/pets/{id}', '/pets/{id}')).toBe(true);
    expect(matchesEndpointPattern('/pets/{id}', '/pets/1')).toBe(false);
  });

  it('supports single-segment and multi-segment globs', () => {
    expect(matchesEndpointPattern('/v1/*/health', '/v1/orders/health')).toBe(true);
    expect(matchesEndpointPattern('/v1/*/health', '/v1/a/b/health')).toBe(false);
    expect(matchesEndpointPattern('/admin/**', '/admin')).toBe(true);
    expect(matchesEndpointPattern('/admin/**', '/admin/users')).toBe(true);
    expect(matchesEndpointPattern('/admin/**', '/admin/users/{id}/roles')).toBe(true);
    expect(matchesEndpointPattern('/admin/**', '/administrator')).toBe(false);
    expect(matchesEndpointPattern('/api/**/health', '/api/health')).toBe(true);
    expect(matchesEndpointPattern('/api/**/health', '/api/v1/x/health')).toBe(true);
    expect(matchesEndpointPattern('/users/*', '/users/{id}')).toBe(true);
    expect(matchesEndpointPattern('/users/*', '/users')).toBe(false);
    expect(matchesEndpointPattern('/pets?', '/pets2')).toBe(true);
  });

  it('supports method-prefixed patterns', () => {
    expect(matchesEndpointPattern('DELETE /users/*', '/users/{id}', 'DELETE')).toBe(true);
    expect(matchesEndpointPattern('delete /users/*', '/users/{id}', 'delete')).toBe(true);
    expect(matchesEndpointPattern('DELETE /users/*', '/users/{id}', 'GET')).toBe(false);
    expect(matchesEndpointPattern('DELETE /users/*', '/users/{id}')).toBe(false);
    expect(matchesEndpointPattern('GET /health', '/health', 'get')).toBe(true);
  });
});

describe('config suppression', () => {
  it('suppresses only the method given in a method-prefixed endpoint pattern', async () => {
    const report = await runAudit({
      specPathOrUrl: fixturePath,
      staticOnly: true,
      config: { ignore: { endpoints: ['DELETE /admin/**'] } },
    });
    expect(report.findings.some((f) => f.path === '/admin/users' && f.method === 'DELETE')).toBe(false);
    expect(report.findings.some((f) => f.path === '/admin/users' && f.method === 'GET')).toBe(true);
    expect(report.suppressed?.byReason.configEndpoint).toBe(3);
  });

  it('counts each suppressed finding once, under the first matching reason', async () => {
    const report = await runAudit({
      specPathOrUrl: fixturePath,
      staticOnly: true,
      config: { ignore: { rules: ['ST-003'], endpoints: ['/admin/users'] } },
    });
    expect(report.suppressed).toEqual({
      total: 5,
      byReason: { configRule: 2, configEndpoint: 3, inline: 0, baseline: 0 },
    });
  });
});

describe('inline x-guardrail-ignore', () => {
  it('ignores listed rules on an operation', async () => {
    const spec = writeSpecVariant('inline-op.json', (s) => {
      s.paths['/admin/users'].delete['x-guardrail-ignore'] = ['ST-003'];
    });
    const report = await runAudit({ specPathOrUrl: spec, staticOnly: true });
    const adminDelete = report.findings.filter((f) => f.path === '/admin/users' && f.method === 'DELETE');
    expect(adminDelete.some((f) => f.ruleId === 'ST-003')).toBe(false);
    expect(adminDelete.some((f) => f.ruleId === 'ST-001')).toBe(true);
    // GET on the same path is unaffected
    expect(report.findings.some((f) => f.path === '/admin/users' && f.method === 'GET' && f.ruleId === 'ST-003')).toBe(true);
    expect(report.suppressed?.byReason.inline).toBe(1);
  });

  it('ignores all rules for every operation of a path item when true', async () => {
    const spec = writeSpecVariant('inline-path.json', (s) => {
      s.paths['/admin/users']['x-guardrail-ignore'] = true;
    });
    const report = await runAudit({ specPathOrUrl: spec, staticOnly: true });
    expect(report.findings.some((f) => f.path === '/admin/users')).toBe(false);
    expect(report.suppressed?.byReason.inline).toBe(5);
  });

  it('ignores listed rules across the whole document at root level', async () => {
    const spec = writeSpecVariant('inline-root.json', (s) => {
      s['x-guardrail-ignore'] = ['ST-001'];
    });
    const report = await runAudit({ specPathOrUrl: spec, staticOnly: true });
    expect(report.findings.some((f) => f.ruleId === 'ST-001')).toBe(false);
    expect(report.findings.some((f) => f.ruleId === 'ST-002')).toBe(true);
  });

  it('applies only the root-level extension to findings without a path', () => {
    const spec = {
      raw: { 'x-guardrail-ignore': ['DY-004'], paths: { '/x': { 'x-guardrail-ignore': true } } },
      dereferenced: { paths: { '/x': { 'x-guardrail-ignore': true } } },
      operations: [],
    } as unknown as NormalizedApiSpec;
    expect(isInlineSuppressed(finding({ ruleId: 'DY-004' }), spec)).toBe(true);
    expect(isInlineSuppressed(finding({ ruleId: 'DY-005' }), spec)).toBe(false);
    expect(isInlineSuppressed(finding({ ruleId: 'DY-005', path: '/x' }), spec)).toBe(true);
  });

  it('ignores non-boolean, non-array values', () => {
    const spec = {
      raw: { 'x-guardrail-ignore': 'ST-001' },
      dereferenced: {},
      operations: [],
    } as unknown as NormalizedApiSpec;
    expect(applySuppressions([finding({})], spec, undefined).kept).toHaveLength(1);
  });
});

describe('baseline', () => {
  it('writes a sorted, deduplicated baseline in the documented format', () => {
    const findings = [
      finding({ ruleId: 'ST-002', path: '/b', method: 'get' }),
      finding({ ruleId: 'ST-001', path: '/a', method: 'GET' }),
      finding({ ruleId: 'ST-001', path: '/a', method: 'GET' }),
    ];
    const baseline = createBaseline(findings, '2026-01-01T00:00:00.000Z');
    expect(baseline.version).toBe(1);
    expect(baseline.generatedAt).toBe('2026-01-01T00:00:00.000Z');
    expect(baseline.findings.map((e) => e.ruleId)).toEqual(['ST-001', 'ST-002']);
    expect(baseline.findings[1]).toEqual({
      fingerprint: expect.stringMatching(/^[0-9a-f]{32}$/),
      ruleId: 'ST-002',
      method: 'GET',
      path: '/b',
      title: 'Test finding',
    });
    // Same input in another order produces the same file
    expect(createBaseline([...findings].reverse(), baseline.generatedAt)).toEqual(baseline);
  });

  it('write -> re-run: nothing counts toward the summary or --fail-on', async () => {
    const file = path.join(tmpDir, 'baseline-all.json');
    const first = await runAudit({ specPathOrUrl: fixturePath, staticOnly: true, baseline: null });
    expect(shouldFailAudit(first.summary, 'LOW')).toBe(true);

    const updated = updateBaselineFromReport(first, file);
    expect(updated.summary.total).toBe(0);
    expect(fs.existsSync(file)).toBe(true);
    expect(loadBaseline(file)?.findings).toHaveLength(first.findings.length);

    const second = await runAudit({ specPathOrUrl: fixturePath, staticOnly: true, baseline: file });
    expect(second.findings).toHaveLength(0);
    expect(second.summary.total).toBe(0);
    expect(shouldFailAudit(second.summary, 'INFO')).toBe(false);
    expect(second.baseline?.findings).toHaveLength(first.findings.length);
    expect(second.baseline?.stale).toEqual([]);
    expect(second.suppressed?.byReason.baseline).toBe(first.findings.length);
    expect(formatSuppressionLines(second).join('\n')).toMatch(/10 finding\(s\) suppressed by baseline/);
  });

  it('baseline + new finding: only the new one counts and fails', async () => {
    const file = path.join(tmpDir, 'baseline-new.json');
    const first = await runAudit({ specPathOrUrl: fixturePath, staticOnly: true, baseline: null });
    updateBaselineFromReport(first, file);

    const spec = writeSpecVariant('new-endpoint.json', (s) => {
      s.paths['/internal/debug'] = {
        get: { summary: 'Debug dump', responses: { '200': { description: 'ok' } } },
      };
    });
    const report = await runAudit({ specPathOrUrl: spec, staticOnly: true, baseline: file });
    expect(report.findings.length).toBeGreaterThan(0);
    expect(report.findings.every((f) => f.path === '/internal/debug')).toBe(true);
    expect(report.summary.total).toBe(report.findings.length);
    expect(shouldFailAudit(report.summary, 'HIGH')).toBe(true);
  });

  it('reports stale baseline entries for findings that disappeared', async () => {
    const file = path.join(tmpDir, 'baseline-stale.json');
    const first = await runAudit({ specPathOrUrl: fixturePath, staticOnly: true, baseline: null });
    updateBaselineFromReport(first, file);

    const report = await runAudit({
      specPathOrUrl: fixturePath,
      staticOnly: true,
      baseline: file,
      config: { ignore: { rules: ['ST-003'] } },
    });
    expect(report.baseline?.stale.map((e) => e.ruleId)).toEqual(['ST-003', 'ST-003']);
    expect(report.suppressed?.byReason).toEqual({ configRule: 2, configEndpoint: 0, inline: 0, baseline: 8 });
    const lines = formatSuppressionLines(report);
    expect(lines[0]).toMatch(/2 finding\(s\) ignored \(2 by config rule ignore\)/);
    expect(lines.join('\n')).toMatch(/8 finding\(s\) suppressed by baseline/);
    expect(lines.join('\n')).toMatch(/2 baseline entries no longer detected/);
    expect(formatSuppressionLines(report)[0]).toMatch(/2 finding\(s\) ignored \(2 by config rule ignore\)/);
  });

  it('loads the baseline from config.baseline and fails clearly when missing', async () => {
    const file = path.join(tmpDir, 'baseline-config.json');
    writeBaseline(createBaseline([]), file);
    const report = await runAudit({ specPathOrUrl: fixturePath, staticOnly: true, config: { baseline: file } });
    expect(report.baseline?.file).toBe(file);
    expect(report.summary.total).toBe(10);

    await expect(
      runAudit({ specPathOrUrl: fixturePath, staticOnly: true, config: { baseline: path.join(tmpDir, 'nope.json') } })
    ).rejects.toThrow(/Baseline file not found.*--update-baseline/);
  });

  it('keeps reports without a baseline backward compatible', async () => {
    const report = await runAudit({ specPathOrUrl: fixturePath, staticOnly: true });
    expect(report.baseline).toBeUndefined();
    expect(report.summary.total).toBe(report.findings.length);
  });
});
