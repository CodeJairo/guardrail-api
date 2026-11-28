import http from 'node:http';
import type { AddressInfo } from 'node:net';
import path from 'node:path';
import { describe, it, expect, beforeAll, afterAll, beforeEach } from 'vitest';
import { parseAndNormalizeSpec } from '../../src/parser/index.js';
import {
  collectCredentialHeaderNames,
  createHttpClient,
  UnsafeMethodBlockedError,
} from '../../src/engine/http-client.js';
import { unauthenticatedProbeRule } from '../../src/rules/dynamic/unauthenticated-probe.js';
import { runAudit } from '../../src/engine/runner.js';

interface RecordedRequest {
  method: string;
  path: string;
  headers: http.IncomingHttpHeaders;
}

/**
 * Server that correctly enforces auth on GET endpoints, but leaves DELETE /items/{id}
 * and POST /items unprotected. Records every request it receives.
 */
function startRecordingServer() {
  const requests: RecordedRequest[] = [];
  const server = http.createServer((req, res) => {
    const url = new URL(req.url || '/', 'http://localhost');
    requests.push({ method: req.method || 'GET', path: url.pathname, headers: req.headers });

    if (url.pathname === '/protected' && !req.headers['authorization']) {
      res.writeHead(401).end();
      return;
    }
    if (url.pathname === '/service' && !req.headers['x-service-key']) {
      res.writeHead(401).end();
      return;
    }
    res.writeHead(200, { 'Content-Type': 'application/json' }).end('{"ok":true}');
  });

  return new Promise<{ baseUrl: string; requests: RecordedRequest[]; close: () => Promise<void> }>(
    (resolve) => {
      server.listen(0, () => {
        const { port } = server.address() as AddressInfo;
        resolve({
          baseUrl: `http://localhost:${port}`,
          requests,
          close: () => new Promise<void>((r) => server.close(() => r())),
        });
      });
    }
  );
}

const userHeaders = {
  Authorization: 'Bearer valid-token',
  'X-Service-Key': 'valid-key',
  'X-Trace-Id': 'audit-123',
};

describe('Dynamic probing safety', () => {
  let server: Awaited<ReturnType<typeof startRecordingServer>>;
  let spec: Awaited<ReturnType<typeof parseAndNormalizeSpec>>;
  const fixturePath = path.resolve(__dirname, '../fixtures/auth-enforced.json');

  beforeAll(async () => {
    server = await startRecordingServer();
    spec = await parseAndNormalizeSpec(fixturePath);
  });

  afterAll(async () => {
    await server.close();
  });

  beforeEach(() => {
    server.requests.length = 0;
  });

  it('collects apiKey header names declared in the spec as credentials', () => {
    const names = collectCredentialHeaderNames(spec.securitySchemes, ['X-Custom-Auth']);
    expect(names).toContain('authorization');
    expect(names).toContain('cookie');
    expect(names).toContain('x-service-key');
    expect(names).toContain('x-custom-auth');
  });

  it('DY-001 does not leak user credentials into unauthenticated probes', async () => {
    const client = createHttpClient({
      baseUrl: server.baseUrl,
      customHeaders: userHeaders,
      credentialHeaderNames: collectCredentialHeaderNames(spec.securitySchemes),
    });

    const findings = await unauthenticatedProbeRule.run({ spec, targetUrl: server.baseUrl, client });

    // Endpoints correctly enforce auth: no false-positive bypass findings
    expect(findings).toEqual([]);

    const probed = server.requests.filter((r) => ['/protected', '/service'].includes(r.path));
    expect(probed.length).toBe(2);
    for (const req of probed) {
      expect(req.headers['authorization']).toBeUndefined();
      expect(req.headers['x-service-key']).toBeUndefined();
      // Non-credential custom headers are still forwarded
      expect(req.headers['x-trace-id']).toBe('audit-123');
    }
  });

  it('still sends credentials on regular (authenticated) requests', async () => {
    const client = createHttpClient({ baseUrl: server.baseUrl, customHeaders: userHeaders });
    const res = await client.request({ method: 'get', url: '/protected' });
    expect(res.status).toBe(200);
    expect(server.requests[0].headers['authorization']).toBe('Bearer valid-token');
  });

  it('blocks state-changing methods at the client level in safe mode', async () => {
    const client = createHttpClient({ baseUrl: server.baseUrl });
    await expect(client.request({ method: 'delete', url: '/items/1' })).rejects.toBeInstanceOf(
      UnsafeMethodBlockedError
    );
    expect(server.requests).toEqual([]);
  });

  it('safe mode (default) never sends POST/PUT/PATCH/DELETE during a full audit', async () => {
    const report = await runAudit({
      specPathOrUrl: fixturePath,
      targetUrl: server.baseUrl,
      dynamicOnly: true,
      customHeaders: userHeaders,
    });

    expect(server.requests.length).toBeGreaterThan(0);
    const methods = new Set(server.requests.map((r) => r.method));
    for (const m of methods) {
      expect(['GET', 'HEAD', 'OPTIONS']).toContain(m);
    }

    expect(report.dynamicScope?.mode).toBe('safe');
    expect(report.dynamicScope?.skippedOperations).toEqual(
      expect.arrayContaining([
        { method: 'POST', path: '/items' },
        { method: 'DELETE', path: '/items/{id}' },
      ])
    );
    expect(report.findings.some((f) => f.ruleId === 'DY-001')).toBe(false);
  });

  it('--allow-destructive probes state-changing operations', async () => {
    const report = await runAudit({
      specPathOrUrl: fixturePath,
      targetUrl: server.baseUrl,
      dynamicOnly: true,
      customHeaders: userHeaders,
      allowDestructive: true,
    });

    expect(server.requests.some((r) => r.method === 'DELETE')).toBe(true);
    expect(report.dynamicScope).toEqual({
      mode: 'destructive',
      skippedOperations: [],
      excludedOperations: [],
      disabledRules: [],
    });

    const bypass = report.findings.filter((f) => f.ruleId === 'DY-001');
    expect(bypass.map((f) => `${f.method} ${f.path}`).sort()).toEqual([
      'DELETE /items/{id}',
      'POST /items',
    ]);
  });
});
