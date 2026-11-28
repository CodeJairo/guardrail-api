import http from 'node:http';
import type { AddressInfo } from 'node:net';
import path from 'node:path';
import { describe, it, expect, beforeAll, afterAll, beforeEach } from 'vitest';
import { parseAndNormalizeSpec } from '../../src/parser/index.js';
import { createHttpClient } from '../../src/engine/http-client.js';
import { determineExitCode, EXIT_CODES, runAudit, type AuditSummary } from '../../src/engine/runner.js';
import { unauthenticatedProbeRule } from '../../src/rules/dynamic/unauthenticated-probe.js';
import { payloadFuzzingRule } from '../../src/rules/dynamic/payload-fuzzing.js';
import { DYNAMIC_RULES, STATIC_RULES } from '../../src/rules/registry.js';
import { buildCoverageWarnings } from '../../src/reporter/coverage.js';
import type { DynamicRule, InconclusiveOperation, StaticRule } from '../../src/rules/types.js';

/**
 * - /users/42 answers 200 without auth (bypass), any other user id is 404
 * - /accounts/7 enforces auth (401), any other account id is 404
 * - /stores/main/items/{n} enforces auth; a non-numeric item id crashes with 500
 */
function startServer() {
  const paths: string[] = [];
  const server = http.createServer((req, res) => {
    const pathname = new URL(req.url || '/', 'http://localhost').pathname;
    paths.push(pathname);

    if (pathname === '/users/42') return void res.writeHead(200).end('{"id":42}');
    if (pathname === '/accounts/7') return void res.writeHead(401).end();
    if (pathname === '/stores/main/items/fuzz_not_a_number_string') return void res.writeHead(500).end();
    if (/^\/stores\/main\/items\/\d+$/.test(pathname)) return void res.writeHead(401).end();
    res.writeHead(404).end();
  });

  return new Promise<{ baseUrl: string; paths: string[]; close: () => Promise<void> }>((resolve) => {
    server.listen(0, () => {
      const { port } = server.address() as AddressInfo;
      resolve({
        baseUrl: `http://localhost:${port}`,
        paths,
        close: () => new Promise<void>((r) => server.close(() => r())),
      });
    });
  });
}

/** Returns a URL on which nothing listens (port obtained from an ephemeral bind, then released). */
async function unusedBaseUrl(): Promise<string> {
  const server = http.createServer();
  await new Promise<void>((r) => server.listen(0, () => r()));
  const { port } = server.address() as AddressInfo;
  await new Promise<void>((r) => server.close(() => r()));
  return `http://127.0.0.1:${port}`;
}

const zeroSummary: AuditSummary = { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 };

describe('Realistic path parameters, coverage and exit codes', () => {
  let server: Awaited<ReturnType<typeof startServer>>;
  let spec: Awaited<ReturnType<typeof parseAndNormalizeSpec>>;
  const fixturePath = path.resolve(__dirname, '../fixtures/path-examples.json');

  beforeAll(async () => {
    server = await startServer();
    spec = await parseAndNormalizeSpec(fixturePath);
  });

  afterAll(async () => {
    await server.close();
  });

  beforeEach(() => {
    server.paths.length = 0;
  });

  it('DY-001 probes the id documented as example and detects the bypass', async () => {
    const client = createHttpClient({ baseUrl: server.baseUrl });
    const inconclusive: InconclusiveOperation[] = [];
    const findings = await unauthenticatedProbeRule.run({
      spec,
      targetUrl: server.baseUrl,
      client,
      reportInconclusive: (e) => inconclusive.push(e),
    });

    expect(server.paths).toContain('/users/42');
    expect(server.paths).not.toContain('/users/1');
    expect(findings.map((f) => f.path)).toEqual(['/users/{userId}']);
    expect(findings[0].reproduction).toContain('/users/42');

    // /accounts/1 is 404: not a pass, but inconclusive
    expect(inconclusive).toEqual([
      { ruleId: 'DY-001', method: 'GET', path: '/accounts/{accountId}', reason: 'HTTP 404', statusCode: 404 },
    ]);
  });

  it('DY-004 keeps sample values for the path parameters it is not fuzzing', async () => {
    const client = createHttpClient({ baseUrl: server.baseUrl });
    const findings = await payloadFuzzingRule.run({ spec, targetUrl: server.baseUrl, client });

    expect(server.paths).toContain('/stores/main/items/fuzz_not_a_number_string');
    // Fuzzing storeId uses itemId = schema minimum (100)
    expect(server.paths.some((p) => p.startsWith('/stores/fuzz') && p.endsWith('/items/100'))).toBe(true);
    expect(findings.find((f) => f.path === '/stores/{storeId}/items/{itemId}')?.details).toMatchObject({
      parameter: 'itemId',
      statusCode: 500,
    });
  });

  it('runAudit exposes coverage stats and inconclusive operations', async () => {
    const report = await runAudit({ specPathOrUrl: fixturePath, targetUrl: server.baseUrl, dynamicOnly: true });

    expect(report.coverage).toBeDefined();
    const { requests, inconclusive, targetReachable } = report.coverage!;
    expect(targetReachable).toBe(true);
    expect(requests.sent).toBeGreaterThan(0);
    expect(requests.responded).toBe(requests.sent);
    expect(requests.networkErrors).toBe(0);
    expect(requests.statusCodes['404']).toBeGreaterThan(0);
    expect(Object.values(requests.statusCodes).reduce((a, b) => a + b, 0)).toBe(requests.sent);
    expect(inconclusive.map((i) => i.path)).toEqual(['/accounts/{accountId}']);
    expect(buildCoverageWarnings(report.coverage!).join('\n')).toContain('pathParams');

    expect(report.errors).toEqual([]);
    expect(determineExitCode(report, 'CRITICAL')).toBe(EXIT_CODES.FINDINGS);
  });

  it('config pathParams take precedence and resolve inconclusive operations', async () => {
    const report = await runAudit({
      specPathOrUrl: fixturePath,
      targetUrl: server.baseUrl,
      dynamicOnly: true,
      config: { pathParams: { accountId: '7' } },
    });

    expect(server.paths).toContain('/accounts/7');
    expect(report.coverage?.inconclusive).toEqual([]);
    expect(report.findings.some((f) => f.path === '/accounts/{accountId}')).toBe(false);
  });

  it('static-only audits have no coverage section', async () => {
    const report = await runAudit({ specPathOrUrl: fixturePath, staticOnly: true });
    expect(report.coverage).toBeUndefined();
    expect(report.errors).toEqual([]);
  });

  it('an unreachable target is reported as a scanner error (exit code 2)', async () => {
    const targetUrl = await unusedBaseUrl();
    const report = await runAudit({ specPathOrUrl: fixturePath, targetUrl, dynamicOnly: true, timeout: 2000 });

    const { requests, targetReachable, inconclusive } = report.coverage!;
    expect(targetReachable).toBe(false);
    expect(requests.sent).toBeGreaterThan(0);
    expect(requests.networkErrors).toBe(requests.sent);
    expect(requests.responded).toBe(0);
    expect(inconclusive.length).toBe(3);
    expect(inconclusive.every((i) => i.reason.startsWith('network error'))).toBe(true);

    expect(report.findings).toEqual([]);
    expect(determineExitCode(report, 'CRITICAL')).toBe(EXIT_CODES.SCANNER_ERROR);
  });

  it('rule execution errors land in report.errors, not in findings', async () => {
    const brokenStatic: StaticRule = {
      id: 'ST-TEST',
      name: 'Broken Static Rule',
      description: 'always throws',
      defaultSeverity: 'LOW',
      run() {
        throw new Error('static boom');
      },
    };
    const brokenDynamic: DynamicRule = {
      id: 'DY-TEST',
      name: 'Broken Dynamic Rule',
      description: 'always throws',
      defaultSeverity: 'LOW',
      async run() {
        throw new TypeError('dynamic boom');
      },
    };
    STATIC_RULES.push(brokenStatic);
    DYNAMIC_RULES.push(brokenDynamic);

    try {
      const report = await runAudit({ specPathOrUrl: fixturePath, targetUrl: server.baseUrl });
      expect(report.errors).toEqual([
        { ruleId: 'ST-TEST', ruleName: 'Broken Static Rule', category: 'static', message: 'static boom' },
        { ruleId: 'DY-TEST', ruleName: 'Broken Dynamic Rule', category: 'dynamic', message: 'dynamic boom' },
      ]);
      expect(report.findings.some((f) => f.ruleId.endsWith('-TEST'))).toBe(false);
      expect(report.findings.some((f) => f.title.startsWith('Error Executing'))).toBe(false);
      expect(determineExitCode(report, 'CRITICAL')).toBe(EXIT_CODES.SCANNER_ERROR);
    } finally {
      STATIC_RULES.splice(STATIC_RULES.indexOf(brokenStatic), 1);
      DYNAMIC_RULES.splice(DYNAMIC_RULES.indexOf(brokenDynamic), 1);
    }
  });

  it('determineExitCode: 0 passed, 1 findings, 2 scanner error (takes precedence)', () => {
    const reachable = {
      requests: { sent: 1, responded: 1, networkErrors: 0, timeouts: 0, statusCodes: { '200': 1 } },
      targetReachable: true,
      inconclusive: [],
    };
    const critical = { ...zeroSummary, critical: 1, total: 1 };

    expect(determineExitCode({ summary: zeroSummary, errors: [] })).toBe(0);
    expect(determineExitCode({ summary: zeroSummary, errors: [], coverage: reachable })).toBe(0);
    expect(determineExitCode({ summary: { ...zeroSummary, low: 1, total: 1 }, errors: [] }, 'CRITICAL')).toBe(0);
    expect(determineExitCode({ summary: critical, errors: [] })).toBe(1);
    expect(
      determineExitCode({
        summary: critical,
        errors: [{ ruleId: 'X', ruleName: 'X', category: 'static', message: 'boom' }],
      })
    ).toBe(2);
    expect(
      determineExitCode({
        summary: zeroSummary,
        errors: [],
        coverage: {
          ...reachable,
          requests: { sent: 3, responded: 0, networkErrors: 3, timeouts: 0, statusCodes: {} },
          targetReachable: false,
        },
      })
    ).toBe(2);
  });
});
