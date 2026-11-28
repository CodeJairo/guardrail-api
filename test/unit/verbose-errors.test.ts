import path from 'node:path';
import { describe, it, expect, beforeAll, afterAll, beforeEach } from 'vitest';
import { parseAndNormalizeSpec } from '../../src/parser/index.js';
import { createHttpClient } from '../../src/engine/http-client.js';
import { detectDisclosure, verboseErrorsRule } from '../../src/rules/dynamic/verbose-errors.js';
import { startRecordingServer, type RecordedRequest, type RecordingServer, type StubResponse } from '../recording-server.js';

const LONG_NODE_STACK =
  'TypeError: Cannot read properties of undefined\n' +
  Array.from({ length: 30 }, (_, i) => `    at handler${i} (/app/src/routes/users.js:${10 + i}:5)`).join('\n');

let debugUnknownRoute = true;

function handler(req: RecordedRequest): StubResponse {
  if (req.method === 'GET' && req.path === '/search') {
    const q = req.query.get('q') ?? '';
    return q.includes("'")
      ? { status: 500, headers: { 'Content-Type': 'text/plain' }, body: "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near ''' at line 1" }
      : { status: 200, body: [] };
  }
  const user = /^\/users\/(.+)$/.exec(req.path);
  if (req.method === 'GET' && user) {
    return /^\d+$/.test(user[1])
      ? { status: 200, body: { id: Number(user[1]) } }
      : { status: 500, body: { error: 'Internal error', stack: LONG_NODE_STACK } };
  }
  if (req.method === 'GET' && req.path.startsWith('/clean/')) {
    return { status: 400, body: { type: 'about:blank', title: 'Bad Request', detail: 'id must be an integer' } };
  }
  if (req.method === 'POST' && req.path === '/upload') {
    // Strict JSON parsing, like express.json(): only objects and arrays are accepted
    try {
      const parsed = JSON.parse(req.body);
      if (typeof parsed !== 'object' || parsed === null) throw new SyntaxError('not an object');
      return { status: 201, body: {} };
    } catch {
      return {
        status: 400,
        headers: { 'Content-Type': 'text/html' },
        body: '<pre>SyntaxError: Unexpected end of JSON input<br> &nbsp; &nbsp;at JSON.parse (&lt;anonymous&gt;)<br> &nbsp; &nbsp;at parse (/srv/api/node_modules/body-parser/lib/types/json.js:92:19)</pre>',
      };
    }
  }
  if (debugUnknownRoute) {
    return {
      status: 404,
      headers: { 'Content-Type': 'text/html' },
      body: "<h1>Page not found</h1><p>You're seeing this error because you have <code>DEBUG = True</code> in your Django settings file.</p>",
    };
  }
  return { status: 404, body: { title: 'Not Found' } };
}

describe('DY-007 Verbose Error Disclosure', () => {
  let server: RecordingServer;
  let spec: Awaited<ReturnType<typeof parseAndNormalizeSpec>>;

  beforeAll(async () => {
    server = await startRecordingServer(handler);
    spec = await parseAndNormalizeSpec(path.resolve(__dirname, '../fixtures/verbose-errors.json'));
  });

  afterAll(async () => {
    await server.close();
  });

  beforeEach(() => {
    server.requests.length = 0;
    debugUnknownRoute = true;
  });

  async function run(allowDestructive = false) {
    const client = createHttpClient({ baseUrl: server.baseUrl, allowDestructive });
    return verboseErrorsRule.run({ spec, targetUrl: server.baseUrl, client });
  }

  it('detects SQL errors, stack traces and debug pages provoked by malformed input', async () => {
    const findings = await run();
    const byPath = Object.fromEntries(findings.map((f) => [f.path ?? 'unknown-route', f]));

    expect(Object.keys(byPath).sort()).toEqual(['/search', '/users/{id}', 'unknown-route']);
    expect(byPath['/search']).toMatchObject({ ruleId: 'DY-007', severity: 'HIGH', method: 'GET' });
    expect(byPath['/search'].details?.evidence).toEqual([
      expect.objectContaining({ kind: 'sql-error', tech: 'MySQL', statusCode: 500 }),
    ]);
    expect(byPath['/search'].reproduction).toContain('/search?q=guardrail');

    expect(byPath['/users/{id}'].severity).toBe('MEDIUM');
    const kinds = (byPath['/users/{id}'].details?.evidence as Array<{ kind: string }>).map((e) => e.kind);
    expect(kinds).toEqual(expect.arrayContaining(['stack-trace', 'file-path']));

    expect(byPath['unknown-route'].severity).toBe('HIGH');
    expect(byPath['unknown-route'].path).toBeUndefined();
    expect(byPath['unknown-route'].details?.evidence).toEqual([
      expect.objectContaining({ kind: 'debug-page', tech: 'Django', statusCode: 404 }),
    ]);
  });

  it('keeps excerpts short instead of copying whole error bodies', async () => {
    const findings = await run();
    for (const f of findings) {
      for (const e of f.details?.evidence as Array<{ excerpt: string }>) {
        expect(e.excerpt.length).toBeLessThanOrEqual(160);
      }
    }
    expect(JSON.stringify(findings)).not.toContain('handler29');
  });

  it('does not report controlled error bodies', async () => {
    debugUnknownRoute = false;
    const findings = await run();
    expect(findings.map((f) => f.path)).not.toContain('/clean/{id}');
    expect(findings.some((f) => f.path === undefined)).toBe(false);
  });

  it('safe mode sends only GET; malformed JSON bodies only with --allow-destructive', async () => {
    const safe = await run();
    expect(server.requests.every((r) => r.method === 'GET')).toBe(true);
    expect(safe.some((f) => f.path === '/upload')).toBe(false);

    server.requests.length = 0;
    const destructive = await run(true);
    const upload = server.requests.find((r) => r.method === 'POST' && r.path === '/upload');
    // The HTTP client may send the truncated document raw or JSON-encode it: both are malformed for the API
    expect(upload?.body).toContain('guardrail');
    expect(destructive.find((f) => f.path === '/upload')).toMatchObject({
      method: 'POST',
      details: { evidence: expect.arrayContaining([expect.objectContaining({ tech: 'Express', kind: 'debug-page' })]) },
    });
  });

  it('recognizes common platform signatures', () => {
    const tech = (body: unknown, headers: Record<string, string> = {}) =>
      detectDisclosure({ data: body, headers }).map((e) => e.tech);
    expect(tech('Traceback (most recent call last):\n  File "/srv/app/views.py", line 3, in get')).toContain('Python');
    expect(tech('at com.acme.Users.find(Users.java:42)')).toContain('Java');
    expect(tech('goroutine 1 [running]:\nmain.main()')).toContain('Go');
    expect(tech('ERROR: ORA-00933: SQL command not properly ended')).toContain('Oracle');
    expect(tech({ message: 'SQLSTATE[42000]: Syntax error' })).toContain('SQL');
    expect(tech('ok', { 'x-debug-token': 'abc123' })).toContain('debug header');
    expect(tech({ error: 'Not found' })).toEqual([]);
  });
});
