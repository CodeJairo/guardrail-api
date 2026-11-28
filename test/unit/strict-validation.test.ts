import path from 'node:path';
import { describe, it, expect } from 'vitest';
import { parseAndNormalizeSpec } from '../../src/parser/index.js';
import { normalizeSpec } from '../../src/parser/normalizer.js';
import {
  analyzeBodySchema,
  strictValidationRule,
  TITLE_MASS_ASSIGNMENT,
  TITLE_UNBOUNDED_INPUTS,
} from '../../src/rules/static/strict-validation.js';
import { missingAuthRule } from '../../src/rules/static/missing-auth.js';
import { unprotectedEndpointsRule } from '../../src/rules/static/unprotected-endpoints.js';
import type { Finding } from '../../src/rules/types.js';

const fixturePath = path.resolve(__dirname, '../fixtures/strict-validation.json');

async function runFixture(): Promise<Finding[]> {
  const spec = await parseAndNormalizeSpec(fixturePath);
  return strictValidationRule.run({ spec, specPath: fixturePath }) as Finding[];
}

function findingsFor(findings: Finding[], method: string, p: string, title?: string): Finding[] {
  return findings.filter((f) => f.method === method && f.path === p && (!title || f.title === title));
}

describe('ST-002 Strict Validation', () => {
  it('aggregates unbounded parameters into one finding per operation', async () => {
    const findings = await runFixture();
    const search = findingsFor(findings, 'GET', '/search', TITLE_UNBOUNDED_INPUTS);
    expect(search).toHaveLength(1);
    expect(search[0].severity).toBe('LOW');
    const inputs = search[0].details?.inputs as { name: string; in: string }[];
    expect(inputs.map((i) => i.name).sort()).toEqual(['X-Trace', 'page', 'q']);
    expect(inputs.find((i) => i.name === 'X-Trace')?.in).toBe('header');
    expect(search[0].details?.count).toBe(3);

    expect(findingsFor(findings, 'GET', '/bounded')).toHaveLength(0);
  });

  it('flags mass assignment for readOnly and sensitive properties, including nested ones', async () => {
    const findings = await runFixture();
    const mass = findingsFor(findings, 'POST', '/users', TITLE_MASS_ASSIGNMENT);
    expect(mass).toHaveLength(1);
    expect(mass[0].severity).toBe('MEDIUM');
    const props = mass[0].details?.properties as { path: string; reason: string }[];
    expect(props).toEqual(
      expect.arrayContaining([
        { path: 'body.id', reason: 'readOnly' },
        { path: 'body.isAdmin', reason: 'sensitive-name' },
        { path: 'body.accounts[].settings.owner_id', reason: 'sensitive-name' },
      ])
    );
    expect(props).toHaveLength(3);
    expect(mass[0].message).toContain('readOnly');
  });

  it('reports nested unbounded body properties with their JSON path', async () => {
    const findings = await runFixture();
    const unbounded = findingsFor(findings, 'POST', '/users', TITLE_UNBOUNDED_INPUTS);
    expect(unbounded).toHaveLength(1);
    const inputs = unbounded[0].details?.inputs as { name: string; in: string }[];
    expect(inputs).toEqual([{ name: 'body.address.zip', in: 'body', type: 'string' }]);
  });

  it('does not flag closed objects or bodies without sensitive properties', async () => {
    const findings = await runFixture();
    // additionalProperties: false + constrained role
    expect(findingsFor(findings, 'PUT', '/users')).toHaveLength(0);
    // open object, but only ordinary fields (status/password are intentionally not sensitive)
    expect(findingsFor(findings, 'POST', '/notes')).toHaveLength(0);
    // oneOf body is typed: no "Untyped Request Body Schema" false positive
    expect(findingsFor(findings, 'POST', '/composed')).toHaveLength(0);
  });

  it('terminates on circular schemas and still inspects composed members', async () => {
    const findings = await runFixture();
    const mass = findingsFor(findings, 'POST', '/tree', TITLE_MASS_ASSIGNMENT);
    expect(mass).toHaveLength(1);
    const props = mass[0].details?.properties as { path: string }[];
    expect(props.map((p) => p.path)).toEqual(['body.meta.tenantId']);
  });

  it('analyzeBodySchema handles a self-referencing in-memory schema', () => {
    const node: any = { type: 'object', properties: { name: { type: 'string' }, role: { type: 'string' } } };
    node.properties.self = node;
    node.properties.list = { type: 'array', items: node };
    node.additionalProperties = node;
    const result = analyzeBodySchema(node);
    expect(result.massAssignment.map((m) => m.path)).toEqual(['body.role']);
    expect(result.unbounded.map((u) => u.name)).toEqual(['body.name', 'body.role']);
  });

  it('produces different titles per finding kind and one finding per kind and operation', async () => {
    const findings = await runFixture();
    const keys = findings.map((f) => `${f.method}|${f.path}|${f.title}|${String(f.details?.parameter ?? '')}`);
    expect(new Set(keys).size).toBe(keys.length);
  });
});

describe('ST-001 / ST-003 false-positive guards', () => {
  const raw: any = {
    openapi: '3.0.3',
    info: { title: 'fp', version: '1' },
    components: { securitySchemes: { bearer: { type: 'http', scheme: 'bearer' } } },
    paths: {
      '/health': { get: { security: [], responses: {} } },
      '/auth/token': { post: { security: [], responses: {} } },
      '/login': { post: { responses: {} } },
      '/users': { options: { responses: {} }, post: { responses: {} } },
      '/admin/stats': { get: { security: [], responses: {} } },
    },
  };
  const spec = normalizeSpec(raw, raw);

  it('ST-001 skips explicit `security: []` operations, OPTIONS preflight and auth bootstrap endpoints', () => {
    const findings = missingAuthRule.run({ spec, specPath: 'inline' }) as Finding[];
    const flagged = findings.filter((f) => f.path).map((f) => `${f.method} ${f.path}`).sort();
    // POST /login has no `security: []` but must be public (shared exclusion with ST-003)
    expect(flagged).toEqual(['POST /users']);
  });

  it('ST-003 ignores auth bootstrap endpoints and tiers generic resource keywords', () => {
    const findings = unprotectedEndpointsRule.run({ spec, specPath: 'inline' }) as Finding[];
    const byOp = Object.fromEntries(findings.map((f) => [`${f.method} ${f.path}`, f.severity]));
    expect(byOp['POST /auth/token']).toBeUndefined();
    expect(byOp['POST /login']).toBeUndefined();
    expect(byOp['OPTIONS /users']).toBeUndefined();
    expect(byOp['POST /users']).toBe('HIGH');
    // explicitly public, but sensitive: still CRITICAL
    expect(byOp['GET /admin/stats']).toBe('CRITICAL');
  });
});
