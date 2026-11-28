import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { describe, it, expect } from 'vitest';
import { runAudit } from '../../src/engine/runner.js';
import type { AuditReport } from '../../src/engine/runner.js';
import { fingerprintFinding } from '../../src/engine/fingerprint.js';
import {
  FINGERPRINT_KEY,
  SECURITY_SEVERITY_SCORES,
  generateSarifReport,
  severityToSarifLevel,
} from '../../src/reporter/sarif.js';

const repoRoot = path.resolve(__dirname, '../..');
const fixturePath = path.resolve(__dirname, '../fixtures/petstore-vulnerable.json');
const yamlFixturePath = path.resolve(__dirname, '../fixtures/petstore-vulnerable.yaml');
const pkgVersion = JSON.parse(fs.readFileSync(path.join(repoRoot, 'package.json'), 'utf8')).version;

const sarifFor = (report: AuditReport, srcRoot = repoRoot) => JSON.parse(generateSarifReport(report, { srcRoot }));

describe('SARIF 2.1.0 Reporter for GitHub Code Scanning', () => {
  it('should generate valid SARIF 2.1.0 JSON matching the specification', async () => {
    const report = await runAudit({ specPathOrUrl: fixturePath, staticOnly: true });
    const parsed = sarifFor(report);

    expect(parsed.$schema).toContain('sarif-schema-2.1.0.json');
    expect(parsed.version).toBe('2.1.0');
    expect(parsed.runs).toBeInstanceOf(Array);
    expect(parsed.runs.length).toBe(1);

    const run = parsed.runs[0];
    expect(run.tool.driver.name).toBe('guardrail-api');
    expect(run.tool.driver.version).toBe(pkgVersion);
    expect(run.tool.driver.informationUri).toBe('https://github.com/CodeJairo/guardrail-api');
    expect(run.tool.driver.rules.length).toBeGreaterThan(0);
    expect(run.results.length).toBe(report.findings.length);

    const ruleIds = run.tool.driver.rules.map((r: any) => r.id);
    expect(new Set(ruleIds).size).toBe(ruleIds.length);

    for (const result of run.results) {
      expect(result.ruleId).toBeDefined();
      expect(ruleIds[result.ruleIndex]).toBe(result.ruleId);
      expect(['error', 'warning', 'note']).toContain(result.level);
      expect(typeof result.message.text).toBe('string');
      expect(result.locations).toHaveLength(1);
    }
  });

  it('uses a repo-relative uri with %SRCROOT% and declares originalUriBaseIds', async () => {
    const report = await runAudit({ specPathOrUrl: fixturePath, staticOnly: true });
    const run = sarifFor(report).runs[0];

    const artifact = run.results[0].locations[0].physicalLocation.artifactLocation;
    expect(artifact.uri).toBe('test/fixtures/petstore-vulnerable.json');
    expect(artifact.uriBaseId).toBe('%SRCROOT%');

    const base = run.originalUriBaseIds['%SRCROOT%'].uri;
    expect(base).toBe(`${pathToFileURL(repoRoot).href}/`);
    expect(base.endsWith('/')).toBe(true);
  });

  it('keeps remote URL specs as-is and files outside srcRoot as absolute file URIs', () => {
    const report: AuditReport = {
      specTitle: 't',
      specVersion: '1',
      specSource: 'https://example.com/openapi.yaml',
      startTime: new Date().toISOString(),
      endTime: new Date().toISOString(),
      durationMs: 0,
      totalOperations: 0,
      findings: [
        { ruleId: 'ST-001', title: 'x', severity: 'HIGH', category: 'static', message: 'm', remediation: 'r' },
      ],
      summary: { critical: 0, high: 1, medium: 0, low: 0, info: 0, total: 1 },
    };
    let run = sarifFor(report).runs[0];
    let artifact = run.results[0].locations[0].physicalLocation.artifactLocation;
    expect(artifact).toEqual({ uri: 'https://example.com/openapi.yaml' });
    expect(run.originalUriBaseIds).toBeUndefined();
    expect(run.results[0].locations[0].physicalLocation.region).toBeUndefined();

    run = sarifFor({ ...report, specSource: fixturePath }, path.join(repoRoot, 'src')).runs[0];
    artifact = run.results[0].locations[0].physicalLocation.artifactLocation;
    expect(artifact.uri).toBe(pathToFileURL(fixturePath).href);
    expect(artifact.uriBaseId).toBeUndefined();
  });

  it('adds a region pointing at the operation line in the spec (JSON and YAML)', async () => {
    const report = await runAudit({ specPathOrUrl: fixturePath, staticOnly: true });
    const run = sarifFor(report).runs[0];

    const adminDelete = run.results.find(
      (r: any) => r.ruleId === 'ST-003' && r.locations[0].logicalLocations[0].name === 'DELETE /admin/users'
    );
    expect(adminDelete).toBeDefined();
    expect(adminDelete.locations[0].physicalLocation.region).toEqual({ startLine: 119, startColumn: 7 });

    // Per-parameter findings point at the parameter object
    const limitParam = run.results.find(
      (r: any) => r.ruleId === 'ST-002' && r.properties.details?.parameter === 'limit'
    );
    expect(limitParam.locations[0].physicalLocation.region).toEqual({ startLine: 54, startColumn: 11 });

    // Aggregated per-operation findings point at the operation
    const unboundedGetById = run.results.find(
      (r: any) =>
        r.ruleId === 'ST-002' &&
        r.locations[0].logicalLocations[0].name === 'GET /pets/{id}' &&
        r.message.text.includes('Unbounded Input Parameters')
    );
    expect(unboundedGetById.locations[0].physicalLocation.region).toEqual({ startLine: 91, startColumn: 7 });

    for (const result of run.results) {
      expect(result.locations[0].physicalLocation.region.startLine).toBeGreaterThanOrEqual(1);
    }

    const yamlRun = sarifFor(await runAudit({ specPathOrUrl: yamlFixturePath, staticOnly: true })).runs[0];
    const yamlGet = yamlRun.results.find(
      (r: any) => r.ruleId === 'ST-001' && r.locations[0].logicalLocations[0].name === 'GET /pets'
    );
    expect(yamlGet.locations[0].physicalLocation.region).toEqual({ startLine: 10, startColumn: 5 });
  });

  it('emits stable partialFingerprints that match fingerprintFinding', async () => {
    const reportA = await runAudit({ specPathOrUrl: fixturePath, staticOnly: true });
    const reportB = await runAudit({ specPathOrUrl: fixturePath, staticOnly: true });
    const a = sarifFor(reportA).runs[0].results;
    const b = sarifFor(reportB).runs[0].results;

    const fpsA = a.map((r: any) => r.partialFingerprints[FINGERPRINT_KEY]);
    const fpsB = b.map((r: any) => r.partialFingerprints[FINGERPRINT_KEY]);
    expect(fpsA).toEqual(fpsB);
    expect(fpsA).toEqual(reportA.findings.map(fingerprintFinding));
    for (const fp of fpsA) expect(fp).toMatch(/^[0-9a-f]{32}$/);
    expect(new Set(fpsA).size).toBe(fpsA.length);
  });

  it('declares security-severity, tags, precision and helpUri on each rule', async () => {
    const report = await runAudit({ specPathOrUrl: fixturePath, staticOnly: true });
    const run = sarifFor(report).runs[0];

    for (const rule of run.tool.driver.rules) {
      expect(rule.helpUri).toBe(`https://github.com/CodeJairo/guardrail-api#${rule.id.toLowerCase()}`);
      expect(rule.shortDescription.text).toBeTruthy();
      expect(rule.properties.tags).toContain('security');
      expect(['very-high', 'high', 'medium', 'low']).toContain(rule.properties.precision);
      const score = rule.properties['security-severity'];
      expect(typeof score).toBe('string');
      expect(Number(score)).toBeGreaterThan(0);
      expect(Number(score)).toBeLessThanOrEqual(10);
      expect(rule.defaultConfiguration.level).toBeDefined();
    }

    // ST-001 emits a CRITICAL root finding in the fixture: the rule takes the highest severity.
    const st001 = run.tool.driver.rules.find((r: any) => r.id === 'ST-001');
    const hasCritical = report.findings.some((f) => f.ruleId === 'ST-001' && f.severity === 'CRITICAL');
    expect(st001.properties['security-severity']).toBe(
      hasCritical ? SECURITY_SEVERITY_SCORES.CRITICAL : SECURITY_SEVERITY_SCORES.HIGH
    );

    // Result level stays consistent with each finding's own severity.
    run.results.forEach((result: any, i: number) => {
      expect(result.level).toBe(severityToSarifLevel(report.findings[i].severity));
    });
  });

  it('maps severities to GitHub-compatible scores', () => {
    expect(Number(SECURITY_SEVERITY_SCORES.CRITICAL)).toBeGreaterThan(9.0);
    expect(Number(SECURITY_SEVERITY_SCORES.HIGH)).toBeGreaterThanOrEqual(7.0);
    expect(Number(SECURITY_SEVERITY_SCORES.HIGH)).toBeLessThan(9.0);
    expect(Number(SECURITY_SEVERITY_SCORES.MEDIUM)).toBeGreaterThanOrEqual(4.0);
    expect(Number(SECURITY_SEVERITY_SCORES.MEDIUM)).toBeLessThan(7.0);
    expect(Number(SECURITY_SEVERITY_SCORES.LOW)).toBeLessThan(4.0);
  });
});

describe('SARIF tool execution notifications', () => {
  const requests = (over: Partial<NonNullable<AuditReport['coverage']>['requests']> = {}) => ({
    sent: 4,
    responded: 4,
    networkErrors: 0,
    timeouts: 0,
    statusCodes: { '200': 4 },
    ...over,
  });

  it('a complete scan is successful and has no notifications', async () => {
    const report = await runAudit({ specPathOrUrl: fixturePath, staticOnly: true });
    const invocation = sarifFor(report).runs[0].invocations[0];
    expect(invocation.executionSuccessful).toBe(true);
    expect(invocation.toolExecutionNotifications).toBeUndefined();
  });

  it('reports rule execution errors as error notifications and marks the run unsuccessful', async () => {
    const base = await runAudit({ specPathOrUrl: fixturePath, staticOnly: true });
    const report: AuditReport = {
      ...base,
      errors: [{ ruleId: 'ST-001', ruleName: 'Missing Security', category: 'static', message: 'boom' }],
    };
    const run = sarifFor(report).runs[0];
    const invocation = run.invocations[0];

    expect(invocation.executionSuccessful).toBe(false);
    expect(invocation.toolExecutionNotifications).toHaveLength(1);
    const [n] = invocation.toolExecutionNotifications;
    expect(n.level).toBe('error');
    expect(n.descriptor).toEqual({ id: 'ST-001' });
    expect(n.message.text).toContain('boom');
    // Links to the rule descriptor when the rule also has results
    const index = run.tool.driver.rules.findIndex((r: any) => r.id === 'ST-001');
    expect(n.associatedRule).toEqual(index >= 0 ? { id: 'ST-001', index } : { id: 'ST-001' });
  });

  it('reports an unreachable target as an error and the run as unsuccessful', async () => {
    const base = await runAudit({ specPathOrUrl: fixturePath, staticOnly: true });
    const report: AuditReport = {
      ...base,
      findings: [],
      coverage: {
        requests: requests({ responded: 0, networkErrors: 4, statusCodes: {} }),
        targetReachable: false,
        inconclusive: [],
      },
    };
    const invocation = sarifFor(report).runs[0].invocations[0];
    expect(invocation.executionSuccessful).toBe(false);
    expect(invocation.toolExecutionNotifications).toEqual([
      expect.objectContaining({ level: 'error', message: { text: expect.stringContaining('Target unreachable') } }),
    ]);
  });

  it('reports partial network failures and inconclusive probes as warnings without failing the run', async () => {
    const base = await runAudit({ specPathOrUrl: fixturePath, staticOnly: true });
    const report: AuditReport = {
      ...base,
      findings: [],
      coverage: {
        requests: requests({ responded: 3, networkErrors: 1, timeouts: 1 }),
        targetReachable: true,
        inconclusive: [{ ruleId: 'DY-001', method: 'GET', path: '/pets/{id}', reason: 'HTTP 404', statusCode: 404 }],
      },
    };
    const invocation = sarifFor(report).runs[0].invocations[0];
    expect(invocation.executionSuccessful).toBe(true);

    const notes = invocation.toolExecutionNotifications;
    expect(notes).toHaveLength(2);
    expect(notes.every((n: any) => n.level === 'warning')).toBe(true);
    expect(notes[0].message.text).toContain('1 of 4');
    expect(notes[1]).toMatchObject({
      descriptor: { id: 'DY-001' },
      associatedRule: { id: 'DY-001' },
      properties: { method: 'GET', path: '/pets/{id}', statusCode: 404 },
    });
  });
});
