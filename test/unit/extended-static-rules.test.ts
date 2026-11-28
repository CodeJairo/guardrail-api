import fs from 'node:fs';
import path from 'node:path';
import { describe, it, expect, beforeAll } from 'vitest';
import { parseAndNormalizeSpec, normalizeSpec } from '../../src/parser/index.js';
import { runAudit } from '../../src/engine/runner.js';
import { fingerprintFinding } from '../../src/engine/fingerprint.js';
import { insecureTransportRule, isLocalOrReservedHost } from '../../src/rules/static/insecure-transport.js';
import { weakAuthFlowsRule } from '../../src/rules/static/weak-auth-flows.js';
import { classifyUrlInput, ssrfParametersRule } from '../../src/rules/static/ssrf-parameters.js';
import { detectSecret, maskSecret, secretsInExamplesRule } from '../../src/rules/static/secrets-in-examples.js';
import type { Finding, NormalizedApiSpec } from '../../src/rules/types.js';
import { FAKE_SECRETS, materializeFixture } from '../fake-secrets.js';

const fixture = (name: string) => path.resolve(__dirname, '../fixtures', name);
// Fixtures hold {{FAKE_*}} placeholders; see test/fake-secrets.ts
const OAS3 = materializeFixture(fixture('extended-static-rules.yaml'));
const SWAGGER2 = materializeFixture(fixture('swagger2-insecure.json'));

/** 1-based line of the first occurrence of `needle` in a fixture. */
const lineOf = (file: string, needle: string): number => {
  const index = fs.readFileSync(file, 'utf8').split('\n').findIndex((l) => l.includes(needle));
  if (index < 0) throw new Error(`'${needle}' not found in ${file}`);
  return index + 1;
};

/** Builds a normalized spec from an inline document (no $refs). */
const inlineSpec = (doc: any): NormalizedApiSpec => normalizeSpec(doc, doc);
const run = (rule: { run: (ctx: any) => any }, spec: NormalizedApiSpec): Finding[] => rule.run({ spec, specPath: 'inline' });

let oas3: NormalizedApiSpec;
let swagger2: NormalizedApiSpec;
beforeAll(async () => {
  oas3 = await parseAndNormalizeSpec(OAS3);
  swagger2 = await parseAndNormalizeSpec(SWAGGER2);
});

describe('ST-004 Insecure Transport', () => {
  it('flags plain HTTP servers for real hosts, downgrading to MEDIUM when HTTPS is also offered', () => {
    const servers = run(insecureTransportRule, oas3).filter((f) => f.title.includes('Unencrypted'));
    expect(servers.map((f) => [f.details?.url, f.severity])).toEqual([
      ['http://api.acme-corp.io/v1', 'MEDIUM'],
      ['http://legacy.acme-corp.io', 'HIGH'],
      ['http://{host}/api', 'HIGH'],
    ]);
    expect(servers.map((f) => f.details?.specPointer)).toEqual(['/servers/0', '/servers/2', '/servers/3']);
  });

  it('ignores loopback, .local/.test, documentation domains and relative URLs', () => {
    for (const host of ['localhost', '127.0.0.1', '[::1]', '0.0.0.0', 'dev-box.local', 'ci.test', 'api.example.com', 'app.localhost']) {
      expect(isLocalOrReservedHost(host)).toBe(true);
    }
    expect(isLocalOrReservedHost('api.acme-corp.io')).toBe(false);
    expect(isLocalOrReservedHost('10.0.0.5')).toBe(false);

    const findings = run(
      insecureTransportRule,
      inlineSpec({
        openapi: '3.0.3',
        info: { title: 't', version: '1' },
        servers: [{ url: 'https://api.acme-corp.io' }, { url: 'http://localhost' }, { url: '/v1' }, { url: 'http://{unknown}/x' }],
        paths: {},
      })
    );
    expect(findings).toHaveLength(0);
  });

  it('checks path- and operation-level servers and attaches path/method', () => {
    const findings = run(
      insecureTransportRule,
      inlineSpec({
        openapi: '3.0.3',
        info: { title: 't', version: '1' },
        paths: { '/upload': { servers: [{ url: 'http://files.acme-corp.io' }], post: { servers: [{ url: 'ws://rt.acme-corp.io' }], responses: {} } } },
      })
    );
    expect(findings.map((f) => [f.path, f.method, f.details?.specPointer])).toEqual([
      ['/upload', undefined, '/paths/~1upload/servers/0'],
      ['/upload', 'POST', '/paths/~1upload/post/servers/0'],
    ]);
  });

  it('flags API keys in the query string (LOW when the scheme is unused)', () => {
    const query = run(insecureTransportRule, oas3).filter((f) => f.title.includes('Query String'));
    expect(query.map((f) => [f.details?.scheme, f.severity])).toEqual([
      ['queryKey', 'MEDIUM'],
      ['unusedQueryKey', 'LOW'],
    ]);
  });

  it('Swagger 2.0: flags explicit http schemes for non-local hosts, not omitted schemes', () => {
    const findings = run(insecureTransportRule, swagger2);
    expect(findings.map((f) => [f.title, f.severity, f.details?.specPointer])).toEqual([
      ['API Server Declared Over Unencrypted Transport', 'HIGH', '/schemes'],
      ['API Key Transmitted in Query String', 'MEDIUM', '/securityDefinitions/queryKey'],
    ]);

    const base = { swagger: '2.0', info: { title: 't', version: '1' }, host: 'api.acme-corp.io', paths: {} };
    expect(run(insecureTransportRule, inlineSpec(base))).toHaveLength(0);
    expect(run(insecureTransportRule, inlineSpec({ ...base, schemes: ['https'] }))).toHaveLength(0);
    expect(run(insecureTransportRule, inlineSpec({ ...base, host: 'localhost:3000', schemes: ['http'] }))).toHaveLength(0);
    expect(run(insecureTransportRule, inlineSpec({ ...base, schemes: ['http', 'https'] }))[0].severity).toBe('MEDIUM');
  });
});

describe('ST-005 Weak OAuth2 Flows', () => {
  it('flags implicit, password (ROPC) and HTTP Basic, honouring usage for severity', () => {
    const findings = run(weakAuthFlowsRule, oas3);
    expect(findings.map((f) => [f.details?.scheme, f.details?.mechanism, f.severity])).toEqual([
      ['legacyOAuth', 'implicit', 'HIGH'],
      ['ropc', 'password', 'LOW'],
      ['basicAuth', 'basic', 'MEDIUM'],
    ]);
    // authorizationCode / clientCredentials / bearer / digest are fine
    const schemes = findings.map((f) => f.details?.scheme);
    expect(schemes).not.toContain('modernOAuth');
    expect(schemes).not.toContain('digestAuth');
    expect(schemes).not.toContain('bearerAuth');
  });

  it('Swagger 2.0: flags `type: basic` and `flow: implicit`, not `flow: accessCode`', () => {
    const findings = run(weakAuthFlowsRule, swagger2);
    expect(findings.map((f) => [f.details?.scheme, f.details?.mechanism, f.severity])).toEqual([
      ['basic', 'basic', 'MEDIUM'],
      ['implicitOAuth', 'implicit', 'HIGH'],
    ]);
    expect(findings[1].details?.specPointer).toBe('/securityDefinitions/implicitOAuth');
  });
});

describe('ST-006 SSRF-Prone Parameters', () => {
  it('aggregates URL inputs per operation, recursing into body schemas', () => {
    const fetch = run(ssrfParametersRule, oas3).find((f) => f.path === '/fetch');
    expect(fetch?.method).toBe('POST');
    expect(fetch?.severity).toBe('MEDIUM');
    expect(fetch?.details?.inputs).toEqual([
      { name: 'redirect_uri', in: 'query', reason: 'name' },
      { name: 'body.url', in: 'body', reason: 'format' },
      { name: 'body.nested.callback_url', in: 'body', reason: 'name' },
      { name: 'body.images[].imageUrl', in: 'body', reason: 'name' },
    ]);
  });

  it('raises severity for unauthenticated operations and accepts ambiguous names with URL evidence', () => {
    const preview = run(ssrfParametersRule, oas3).find((f) => f.path === '/public-preview');
    expect(preview?.severity).toBe('HIGH');
    expect(preview?.details?.inputs).toEqual([{ name: 'target', in: 'query', reason: 'name' }]);
  });

  it('handles circular body schemas', () => {
    const tree = run(ssrfParametersRule, oas3).find((f) => f.path === '/tree');
    expect(tree?.details?.inputs).toEqual([{ name: 'body.link_url', in: 'body', reason: 'name' }]);
  });

  it('does not flag cursors, non-string, enum-restricted or readOnly inputs', () => {
    const findings = run(ssrfParametersRule, oas3);
    expect(findings.find((f) => f.path === '/items')).toBeUndefined();
    expect(findings.find((f) => f.path === '/session')).toBeUndefined();
    expect(classifyUrlInput('next', { type: 'string' })).toBeUndefined();
    expect(classifyUrlInput('next', { type: 'string', example: 'https://a.io/page/2' })).toBe('name');
    expect(classifyUrlInput('callback', { type: 'boolean' })).toBeUndefined();
    expect(classifyUrlInput('url', { type: 'string', enum: ['https://a.io'] })).toBeUndefined();
    expect(classifyUrlInput('selfLink', { type: 'string', format: 'uri', readOnly: true })).toBeUndefined();
    expect(classifyUrlInput('mirrors', { type: 'array', items: { type: 'string', format: 'uri' } })).toBe('format');
    expect(classifyUrlInput('Webhook-URL', { type: 'string' })).toBe('name');
  });

  it('Swagger 2.0: flags formData parameters', () => {
    const findings = run(ssrfParametersRule, swagger2);
    expect(findings).toHaveLength(1);
    expect(findings[0].details?.inputs).toEqual([{ name: 'webhook_url', in: 'formData', reason: 'name' }]);
  });
});

describe('ST-007 Secrets in Spec Examples', () => {
  it('detects provider tokens, keys, JWTs, bearer tokens and high-entropy passwords', () => {
    const findings = run(secretsInExamplesRule, oas3);
    expect(findings.map((f) => [f.details?.kind, f.severity, f.details?.specPointer])).toEqual([
      ['generic-credential', 'MEDIUM', '/components/schemas/Credentials/properties/password/example'],
      ['stripe-live-key', 'HIGH', '/components/schemas/Credentials/properties/stripeKey/default'],
      ['aws-access-key', 'HIGH', '/components/examples/awsCreds/value/accessKeyId'],
      ['private-key', 'CRITICAL', '/components/examples/privateKey/value'],
      ['bearer-token', 'MEDIUM', '/paths/~1session/post/parameters/1/example'],
      ['jwt', 'MEDIUM', '/paths/~1session/post/responses/200/content/application~1json/examples/realJwt/value/access_token'],
    ]);
    const jwt = findings.find((f) => f.details?.kind === 'jwt');
    expect(jwt?.path).toBe('/session');
    expect(jwt?.method).toBe('POST');
  });

  it('skips placeholders, docs keys, the jwt.io sample, descriptions and x- extensions', () => {
    const pointers = run(secretsInExamplesRule, oas3).map((f) => String(f.details?.specPointer));
    for (const skipped of ['backupPassword', 'shortPassword', 'docsKeyId', 'sampleJwt', 'refresh_token', 'X-Session-Token', 'x-internal-notes']) {
      expect(pointers.some((p) => p.includes(skipped))).toBe(false);
    }
    // 'parameters/0' is the 'your-api-key-here' placeholder header
    expect(pointers).not.toContain('/paths/~1session/post/parameters/0/example');
  });

  it('never prints the secret: only first 4 characters and length', () => {
    const findings = run(secretsInExamplesRule, oas3);
    const serialized = JSON.stringify(findings);
    for (const secret of [FAKE_SECRETS.STRIPE_LIVE, FAKE_SECRETS.AWS_KEY_ID, 'UdjAWtGSU8po#799Nk', '8NPRVdD53X83RZJzzzzgEOzdmenCkhvMdgaKjIg8']) {
      expect(serialized).not.toContain(secret);
    }
    expect(maskSecret(FAKE_SECRETS.STRIPE_LIVE)).toBe('sk_l… (32 chars)');
    expect(findings.find((f) => f.details?.kind === 'bearer-token')?.details?.masked).toBe('8NPR… (40 chars)');
  });

  it('classifies individual values', () => {
    expect(detectSecret(FAKE_SECRETS.GITHUB_PAT_CLASSIC)?.kind).toBe('github-token');
    expect(detectSecret(FAKE_SECRETS.GITHUB_PAT_FINE)?.kind).toBe('github-token');
    expect(detectSecret(FAKE_SECRETS.SLACK_BOT)?.kind).toBe('slack-token');
    expect(detectSecret(FAKE_SECRETS.STRIPE_TEST)).toBeUndefined();
    expect(detectSecret(FAKE_SECRETS.STRIPE_LIVE_PLACEHOLDER)).toBeUndefined();
    expect(detectSecret('Bearer <token>')).toBeUndefined();
    expect(detectSecret('Bearer aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa')).toBeUndefined();
    expect(detectSecret('your-api-key', 'apiKey')).toBeUndefined();
    expect(detectSecret('9f8Kq2LmZx7Rt4Vw', 'client_secret')?.kind).toBe('generic-credential');
    expect(detectSecret('9f8Kq2LmZx7Rt4Vw', 'description')).toBeUndefined();
    expect(detectSecret('MyTestPassword2024!', 'password')).toBeUndefined();
  });

  it('Swagger 2.0: scans response `examples` by media type', () => {
    const findings = run(secretsInExamplesRule, swagger2);
    expect(findings.map((f) => [f.details?.kind, f.path, f.method])).toEqual([['github-token', '/hooks', 'POST']]);
  });
});

describe('ST-004..ST-007 source locations and fingerprints', () => {
  it('maps root-level findings to the server entry / security scheme / example key', async () => {
    const report = await runAudit({ specPathOrUrl: OAS3, staticOnly: true });
    const byPointer = (pointer: string) => report.findings.find((f) => f.details?.specPointer === pointer);

    expect(byPointer('/servers/2')?.location).toEqual({ line: lineOf(OAS3, 'http://legacy.acme-corp.io'), column: 5 });
    expect(byPointer('/components/securitySchemes/queryKey')?.location?.line).toBe(lineOf(OAS3, '    queryKey:'));
    expect(byPointer('/components/securitySchemes/legacyOAuth/flows/implicit')?.location?.line).toBe(
      lineOf(OAS3, '        implicit:')
    );
    expect(byPointer('/components/examples/awsCreds/value/accessKeyId')?.location?.line).toBe(
      lineOf(OAS3, FAKE_SECRETS.AWS_KEY_ID)
    );
    const ssrf = report.findings.find((f) => f.ruleId === 'ST-006' && f.path === '/fetch');
    expect(ssrf?.location?.line).toBe(lineOf(OAS3, '    post:'));

    const swagger = await runAudit({ specPathOrUrl: SWAGGER2, staticOnly: true });
    const schemes = swagger.findings.find((f) => f.details?.specPointer === '/schemes');
    expect(schemes?.location?.line).toBe(lineOf(SWAGGER2, '"schemes"'));
  });

  it('gives root-level findings of the same rule and title distinct fingerprints', () => {
    const servers = run(insecureTransportRule, oas3).filter((f) => f.title.includes('Unencrypted'));
    expect(new Set(servers.map(fingerprintFinding)).size).toBe(servers.length);
  });
});
