import path from 'node:path';
import { describe, it, expect, beforeAll, afterAll, beforeEach } from 'vitest';
import { parseAndNormalizeSpec } from '../../src/parser/index.js';
import { createHttpClient } from '../../src/engine/http-client.js';
import {
  findUndocumentedProperties,
  isSensitivePropertyName,
  undocumentedResponsePropertiesRule,
} from '../../src/rules/dynamic/undocumented-response-properties.js';
import { startRecordingServer, type RecordingServer, type StubResponse } from '../recording-server.js';

function handler(req: { method: string; path: string }): StubResponse {
  switch (`${req.method} ${req.path}`) {
    case 'GET /users/7':
      return {
        status: 200,
        body: {
          id: 7,
          name: 'Ada',
          email: 'ada@example.com',
          passwordHash: '$2b$10$abcdefghijklmnopqrstuv',
          address: { city: 'Bogotá', internalCode: 'Z-9' },
        },
      };
    case 'PUT /users/7':
      return { status: 200, body: { id: 7, secret: 'x' } };
    case 'GET /items':
      return {
        status: 200,
        body: [
          { id: 1, label: 'a', meta: null, extra: 1, nextPageToken: 'p2' },
          { id: 2, label: 'b', meta: { x: 1, y: 2 } },
        ],
      };
    case 'GET /open':
      return { status: 200, body: { a: 'x', b: 'y' } };
    case 'GET /freeform':
      return { status: 200, body: { anything: true } };
    case 'GET /maps':
      return { status: 200, body: { k1: { v: 1, clientSecret: 'shh' } } };
    case 'GET /text':
      return { status: 200, headers: { 'Content-Type': 'text/plain' }, body: 'a=1&password=x' };
    case 'GET /undocumented-status':
      return { status: 203, body: { a: 'x', token: 't' } };
    default:
      return { status: 404 };
  }
}

describe('DY-006 Undocumented Response Properties', () => {
  let server: RecordingServer;
  let spec: Awaited<ReturnType<typeof parseAndNormalizeSpec>>;

  beforeAll(async () => {
    server = await startRecordingServer(handler);
    spec = await parseAndNormalizeSpec(path.resolve(__dirname, '../fixtures/data-exposure.json'));
  });

  afterAll(async () => {
    await server.close();
  });

  beforeEach(() => {
    server.requests.length = 0;
  });

  async function run(allowDestructive = false) {
    const client = createHttpClient({ baseUrl: server.baseUrl, allowDestructive });
    return undocumentedResponsePropertiesRule.run({ spec, targetUrl: server.baseUrl, client });
  }

  it('reports undocumented properties, one finding per operation, sensitive ones as HIGH', async () => {
    const findings = await run();
    const byPath = Object.fromEntries(findings.map((f) => [f.path, f]));

    expect(Object.keys(byPath).sort()).toEqual(['/items', '/maps', '/users/{id}']);

    expect(byPath['/users/{id}']).toMatchObject({
      ruleId: 'DY-006',
      severity: 'HIGH',
      method: 'GET',
      details: {
        statusCode: 200,
        undocumentedProperties: ['$.passwordHash', '$.address.internalCode'],
        sensitiveProperties: ['$.passwordHash', '$.address.internalCode'],
      },
    });
    expect(byPath['/items']).toMatchObject({
      severity: 'LOW',
      details: { undocumentedProperties: ['$[*].extra', '$[*].meta.y'], sensitiveProperties: [] },
    });
    expect(byPath['/maps']).toMatchObject({
      severity: 'HIGH',
      details: { undocumentedProperties: ['$.k1.clientSecret'] },
    });
  });

  it('never copies response values into the finding', async () => {
    const findings = await run();
    const serialized = JSON.stringify(findings);
    expect(serialized).not.toContain('$2b$10$');
    expect(serialized).not.toContain('shh');
  });

  it('safe mode only sends GET; destructive mode does not add write probes', async () => {
    await run();
    expect(server.requests.every((r) => r.method === 'GET')).toBe(true);
    server.requests.length = 0;
    await run(true);
    expect(server.requests.every((r) => r.method === 'GET')).toBe(true);
  });

  it('handles composition, nullable values and explicit openness', () => {
    const schema = {
      oneOf: [
        { type: 'object', properties: { kind: { type: 'string' }, a: { type: 'integer' } } },
        { type: 'object', properties: { kind: { type: 'string' }, b: { type: 'integer' } } },
      ],
    };
    expect([...findUndocumentedProperties({ kind: 'x', a: 1, b: 2, c: 3 }, schema)]).toEqual(['$.c']);
    expect([...findUndocumentedProperties({ n: null }, { type: 'object', properties: { n: { nullable: true, type: 'object', properties: {} } } })]).toEqual([]);
    expect([...findUndocumentedProperties({ 'x-y': 1 }, { type: 'object', properties: { a: {} } })]).toEqual(['$["x-y"]']);
    expect([...findUndocumentedProperties({ en: 'hi' }, { type: 'object', properties: { a: {} }, patternProperties: { '^[a-z]{2}$': { type: 'string' } } })]).toEqual([]);
  });

  it('classifies sensitive property names', () => {
    for (const name of ['password', 'passwordHash', 'password_hash', 'apiKey', 'refresh_token', 'ssn', 'internalId', 'creditCardNumber', 'mfaSecret']) {
      expect(isSensitivePropertyName(name)).toBe(true);
    }
    for (const name of ['name', 'email', 'nextPageToken', 'createdAt', 'hashtags', 'spinner']) {
      expect(isSensitivePropertyName(name)).toBe(false);
    }
  });
});
