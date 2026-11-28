import path from 'node:path';
import { describe, it, expect, beforeAll, afterAll, beforeEach } from 'vitest';
import { runAudit } from '../../src/engine/runner.js';
import { startRecordingServer, type RecordingServer } from '../recording-server.js';

/**
 * Ignoring an endpoint or a rule must stop the requests, not only hide findings:
 * a state-changing GET (like VAmPI's /createdb) would otherwise run even in safe mode.
 */
describe('Dynamic probe exclusions', () => {
  const fixturePath = path.resolve(__dirname, '../fixtures/probe-exclusions.json');
  const auth = { Authorization: 'Bearer token-a' };
  let server: RecordingServer;

  beforeAll(async () => {
    server = await startRecordingServer(() => ({ status: 200, body: { ok: true } }));
  });

  afterAll(async () => {
    await server.close();
  });

  beforeEach(() => {
    server.requests.length = 0;
  });

  const audit = (config?: Parameters<typeof runAudit>[0]['config']) =>
    runAudit({
      specPathOrUrl: fixturePath,
      targetUrl: server.baseUrl,
      dynamicOnly: true,
      customHeaders: auth,
      config,
    });

  it('probes every documented endpoint when nothing is ignored (control)', async () => {
    await audit();
    expect(server.requests.some((r) => r.path === '/createdb')).toBe(true);
  });

  it('never sends a request to endpoints matched by ignore.endpoints', async () => {
    const report = await audit({ ignore: { endpoints: ['GET /createdb'] } });

    expect(server.requests.length).toBeGreaterThan(0);
    expect(server.requests.filter((r) => r.path === '/createdb')).toEqual([]);
    expect(report.dynamicScope?.excludedOperations).toEqual([{ method: 'GET', path: '/createdb' }]);
  });

  it.each([
    ['ignore.rules', { ignore: { rules: ['DY-004'] } }],
    ['rules: off', { rules: { 'DY-004': 'off' as const } }],
  ])('does not run a dynamic rule disabled via %s', async (_label, config) => {
    const report = await audit(config);

    // DY-004's integer fuzz value never reaches the server
    expect(server.requests.some((r) => r.path.includes('fuzz_not_a_number_string'))).toBe(false);
    expect(report.dynamicScope?.disabledRules).toEqual(['DY-004']);
  });

  it('honours x-guardrail-ignore on an operation for the listed rule only', async () => {
    await audit();

    const reports = server.requests.filter((r) => r.path === '/reports');
    // DY-001 (unauthenticated probe) skips it...
    expect(reports.some((r) => r.headers.authorization === undefined)).toBe(false);
    // ...while other rules still probe /items/{id} without credentials, proving DY-001 ran
    expect(server.requests.some((r) => r.path === '/items/7' && r.headers.authorization === undefined)).toBe(true);
  });
});
