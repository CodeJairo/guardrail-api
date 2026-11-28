import path from 'node:path';
import { describe, it, expect, beforeAll, afterAll, beforeEach } from 'vitest';
import { parseAndNormalizeSpec } from '../../src/parser/index.js';
import { collectCredentialHeaderNames, createHttpClient } from '../../src/engine/http-client.js';
import { bolaProbeRule, compareBodies } from '../../src/rules/dynamic/bola-probe.js';
import { runAudit } from '../../src/engine/runner.js';
import type { InconclusiveOperation, SkippedRule } from '../../src/rules/types.js';
import { startRecordingServer, type RecordingServer } from '../recording-server.js';

const TOKEN_A = 'Bearer token-a-SECRET';
const TOKEN_B = 'Bearer token-b-SECRET';

/**
 * - /orders/ord-a-1: vulnerable, any authenticated user gets A's order (identity fields match)
 * - /docs/d-1: vulnerable, same body for everyone (only a volatile timestamp differs)
 * - /invoices/inv-a-1 (B gets 403) and /profiles/p-a (B gets 404): protected
 * - /settings/theme: each user gets their own object (different ids): not BOLA
 * - /notes/n-1: 404 even for A: inconclusive
 */
function handler(req: { path: string; headers: Record<string, any> }) {
  const auth = req.headers['authorization'];
  const who = auth === TOKEN_A ? 'a' : auth === TOKEN_B ? 'b' : undefined;
  if (req.path.startsWith('/public/')) return { status: 200, body: { slug: 'hello' } };
  if (!who) return { status: 401 };
  switch (req.path) {
    case '/orders/ord-a-1':
      return { status: 200, body: { id: 'ord-a-1', ownerId: 'user-a', total: 10, servedAt: Math.random() } };
    case '/invoices/inv-a-1':
      return who === 'a' ? { status: 200, body: { id: 'inv-a-1' } } : { status: 403 };
    case '/profiles/p-a':
      return who === 'a' ? { status: 200, body: { id: 'p-a' } } : { status: 404 };
    case '/docs/d-1':
      return { status: 200, body: { title: 'Q3 plan', content: 'numbers', timestamp: Math.random() } };
    case '/settings/theme':
      return {
        status: 200,
        body: who === 'a' ? { id: 'set-a', value: 'dark' } : { id: 'set-b', value: 'light' },
      };
    default:
      return { status: 404 };
  }
}

describe('DY-005 Broken Object Level Authorization', () => {
  let server: RecordingServer;
  let spec: Awaited<ReturnType<typeof parseAndNormalizeSpec>>;
  const fixturePath = path.resolve(__dirname, '../fixtures/bola.json');
  const primaryHeaders = { Authorization: TOKEN_A, 'X-Trace-Id': 'audit-1' };
  const secondaryHeaders = { Authorization: TOKEN_B };

  beforeAll(async () => {
    server = await startRecordingServer(handler);
    spec = await parseAndNormalizeSpec(fixturePath);
  });

  afterAll(async () => {
    await server.close();
  });

  beforeEach(() => {
    server.requests.length = 0;
  });

  async function runRule(pathParams: Record<string, string> = { profileId: 'p-a' }) {
    const client = createHttpClient({
      baseUrl: server.baseUrl,
      customHeaders: primaryHeaders,
      credentialHeaderNames: collectCredentialHeaderNames(spec.securitySchemes),
    });
    const inconclusive: InconclusiveOperation[] = [];
    const skipped: SkippedRule[] = [];
    const findings = await bolaProbeRule.run({
      spec,
      targetUrl: server.baseUrl,
      client,
      pathParams,
      secondaryHeaders,
      reportInconclusive: (e) => inconclusive.push(e),
      reportRuleSkipped: (e) => skipped.push(e),
    });
    return { findings, inconclusive, skipped };
  }

  it('reports objects of identity A returned to identity B', async () => {
    const { findings, skipped } = await runRule();

    expect(skipped).toEqual([]);
    expect(findings.map((f) => f.path).sort()).toEqual(['/docs/{docId}', '/orders/{orderId}']);
    for (const f of findings) {
      expect(f.ruleId).toBe('DY-005');
      expect(f.severity).toBe('CRITICAL');
      expect(f.method).toBe('GET');
    }
    const order = findings.find((f) => f.path === '/orders/{orderId}')!;
    expect(order.details).toMatchObject({
      resourceIds: { orderId: 'ord-a-1' },
      statusA: 200,
      statusB: 200,
      matchedBy: 'identity-fields',
      identityFields: { id: 'ord-a-1', ownerId: 'user-a' },
    });
    expect(findings.find((f) => f.path === '/docs/{docId}')!.details?.matchedBy).toBe('body-hash');
  });

  it('masks identity B credentials in the reproduction and never leaks tokens', async () => {
    const { findings } = await runRule();
    const order = findings.find((f) => f.path === '/orders/{orderId}')!;

    expect(order.reproduction).toBe(
      `curl -i -X GET "${server.baseUrl}/orders/ord-a-1" -H "Authorization: Bearer <redacted>"`
    );
    expect(JSON.stringify(findings)).not.toContain('SECRET');
  });

  it('sends B requests with B credentials only, keeping non-credential headers', async () => {
    await runRule();
    const orderRequests = server.requests.filter((r) => r.path === '/orders/ord-a-1');
    expect(orderRequests.map((r) => r.headers['authorization'])).toEqual([TOKEN_A, TOKEN_B]);
    expect(orderRequests.every((r) => r.headers['x-trace-id'] === 'audit-1')).toBe(true);
  });

  it('passes endpoints where B gets 403/404 or its own object', async () => {
    const { findings, inconclusive } = await runRule();
    const flagged = findings.map((f) => f.path);
    expect(flagged).not.toContain('/invoices/{invoiceId}');
    expect(flagged).not.toContain('/profiles/{profileId}');
    expect(flagged).not.toContain('/settings/{key}');
    expect(inconclusive.map((i) => i.path)).toEqual(['/notes/{noteId}']);
  });

  it('records inconclusive operations when A is not 2xx or no resource ID is known', async () => {
    const { inconclusive } = await runRule({});
    expect(inconclusive).toEqual(
      expect.arrayContaining([
        { ruleId: 'DY-005', method: 'GET', path: '/notes/{noteId}', reason: 'identity A got HTTP 404', statusCode: 404 },
        expect.objectContaining({
          ruleId: 'DY-005',
          path: '/profiles/{profileId}',
          reason: expect.stringContaining('no known resource ID'),
        }),
      ])
    );
    // Identity B is never sent for an object A cannot read
    expect(server.requests.filter((r) => r.path === '/notes/n-1').length).toBe(1);
  });

  it('never probes public operations nor state-changing methods in safe mode', async () => {
    await runRule();
    expect(server.requests.some((r) => r.path.startsWith('/public/'))).toBe(false);
    expect(server.requests.every((r) => r.method === 'GET')).toBe(true);
  });

  it('is skipped (and says so) without a secondary identity', async () => {
    const report = await runAudit({
      specPathOrUrl: fixturePath,
      targetUrl: server.baseUrl,
      dynamicOnly: true,
      customHeaders: primaryHeaders,
    });

    expect(report.findings.some((f) => f.ruleId === 'DY-005')).toBe(false);
    expect(report.coverage?.inconclusive.some((i) => i.ruleId === 'DY-005')).toBe(false);
    expect(report.coverage?.skippedRules).toEqual([
      expect.objectContaining({ ruleId: 'DY-005', hint: expect.stringContaining('--auth-b') }),
    ]);
    expect(server.requests.some((r) => r.headers['authorization'] === TOKEN_B)).toBe(false);
  });

  it('runAudit wires secondaryHeaders from options and config', async () => {
    const fromOptions = await runAudit({
      specPathOrUrl: fixturePath,
      targetUrl: server.baseUrl,
      dynamicOnly: true,
      customHeaders: primaryHeaders,
      secondaryHeaders,
    });
    const fromConfig = await runAudit({
      specPathOrUrl: fixturePath,
      targetUrl: server.baseUrl,
      dynamicOnly: true,
      config: { customHeaders: primaryHeaders, secondaryHeaders, pathParams: { profileId: 'p-a' } },
    });

    for (const report of [fromOptions, fromConfig]) {
      expect(report.coverage?.skippedRules).toEqual([]);
      expect(
        report.findings.filter((f) => f.ruleId === 'DY-005').map((f) => f.path).sort()
      ).toEqual(['/docs/{docId}', '/orders/{orderId}']);
      expect(report.errors).toEqual([]);
    }
    expect(server.requests.some((r) => r.method === 'DELETE')).toBe(false);
  });
});

describe('DY-005 body comparison', () => {
  it('compares identity fields, ignoring other changes', () => {
    expect(compareBodies({ id: 1, name: 'a' }, { id: 1, name: 'renamed' })).toMatchObject({ equivalent: true });
    expect(compareBodies({ id: 1 }, { id: 2 })).toMatchObject({ equivalent: false });
    expect(compareBodies({ data: { userId: 'u1' } }, { data: { userId: 'u1' } })).toMatchObject({
      equivalent: true,
      matchedBy: 'identity-fields',
    });
  });

  it('treats lists by content and empty bodies as not comparable', () => {
    expect(compareBodies([{ name: 'x' }], [{ name: 'x' }])).toMatchObject({ equivalent: true, matchedBy: 'body-hash' });
    expect(compareBodies([{ name: 'x' }], [{ name: 'y' }])).toMatchObject({ equivalent: false });
    expect(compareBodies([], [])).toMatchObject({ comparable: false });
    expect(compareBodies('', '')).toMatchObject({ comparable: false });
  });
});
