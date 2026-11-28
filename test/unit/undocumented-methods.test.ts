import path from 'node:path';
import { describe, it, expect, beforeAll, afterAll, beforeEach } from 'vitest';
import { parseAndNormalizeSpec } from '../../src/parser/index.js';
import { createHttpClient } from '../../src/engine/http-client.js';
import { undocumentedMethodsRule } from '../../src/rules/dynamic/undocumented-methods.js';
import { startRecordingServer, type RecordedRequest, type RecordingServer, type StubResponse } from '../recording-server.js';

/**
 * - GET /users answers 200 although only POST is documented (shadow listing)
 * - DELETE /items/5 answers 204 although only GET is documented
 * - /reports rejects GET with 405, /health rejects everything but GET with 404
 * - TRACE is echoed with 200
 */
function routedHandler(req: RecordedRequest): StubResponse {
  const route = `${req.method} ${req.path}`;
  switch (route) {
    case 'GET /users':
      return { status: 200, body: [{ id: 1, email: 'ada@example.com' }] };
    case 'POST /users':
      return { status: 201, body: { id: 2 } };
    case 'GET /items/5':
      return { status: 200, body: { id: 5 } };
    case 'DELETE /items/5':
      return { status: 204 };
    case 'GET /health':
      return { status: 200, body: { ok: true } };
    case 'POST /reports':
      return { status: 202 };
  }
  if (req.method === 'TRACE') return { status: 200, headers: { 'Content-Type': 'message/http' }, body: `TRACE ${req.path} HTTP/1.1` };
  if (req.path === '/reports' || req.path === '/items/5') return { status: 405 };
  return { status: 404 };
}

describe('DY-008 Undocumented HTTP Methods', () => {
  let server: RecordingServer;
  let catchAllServer: RecordingServer;
  let spec: Awaited<ReturnType<typeof parseAndNormalizeSpec>>;

  beforeAll(async () => {
    server = await startRecordingServer(routedHandler);
    // SPA-style fallback: every route and method answers 200
    catchAllServer = await startRecordingServer(() => ({ status: 200, body: '<html></html>', headers: { 'Content-Type': 'text/html' } }));
    spec = await parseAndNormalizeSpec(path.resolve(__dirname, '../fixtures/undocumented-methods.json'));
  });

  afterAll(async () => {
    await server.close();
    await catchAllServer.close();
  });

  beforeEach(() => {
    server.requests.length = 0;
    catchAllServer.requests.length = 0;
  });

  async function run(baseUrl: string, allowDestructive = false) {
    const client = createHttpClient({ baseUrl, allowDestructive });
    return undocumentedMethodsRule.run({ spec, targetUrl: baseUrl, client });
  }

  it('safe mode: reports an undocumented GET and sends only safe methods', async () => {
    const findings = await run(server.baseUrl);

    expect(findings.map((f) => `${f.method} ${f.path}`)).toEqual(['GET /users']);
    expect(findings[0]).toMatchObject({
      ruleId: 'DY-008',
      severity: 'MEDIUM',
      details: { statusCode: 200, documentedMethods: ['POST'] },
    });
    expect(findings[0].reproduction).toBe(`curl -i -X GET "${server.baseUrl}/users"`);
    for (const r of server.requests) {
      expect(['GET', 'HEAD', 'OPTIONS']).toContain(r.method);
    }
    // 405 on GET /reports is fine
    expect(server.requests.some((r) => r.path === '/reports')).toBe(true);
  });

  it('destructive mode also probes state-changing methods and TRACE', async () => {
    const findings = await run(server.baseUrl, true);
    const flagged = findings.map((f) => `${f.method} ${f.path}`).sort();

    expect(flagged).toEqual(['DELETE /items/{id}', 'GET /users', 'TRACE /users']);
    expect(findings.find((f) => f.method === 'DELETE')).toMatchObject({ severity: 'HIGH' });
    expect(findings.find((f) => f.method === 'TRACE')).toMatchObject({
      severity: 'MEDIUM',
      title: 'TRACE Method Enabled (Cross-Site Tracing)',
    });
    // Documented methods are never re-sent by this rule
    expect(server.requests.some((r) => r.method === 'POST' && r.path === '/users')).toBe(false);
  });

  it('does not report anything when the API accepts any route (catch-all)', async () => {
    expect(await run(catchAllServer.baseUrl)).toEqual([]);
    expect(catchAllServer.requests.map((r) => r.path)).toEqual(['/guardrail-probe-nonexistent-route']);

    const destructive = await run(catchAllServer.baseUrl, true);
    // Only TRACE (not covered by the per-method control) can still be reported
    expect(destructive.every((f) => f.method === 'TRACE')).toBe(true);
  });
});
