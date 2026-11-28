import fs from 'node:fs';
import path from 'node:path';
import { describe, it, expect } from 'vitest';
import { annotateFindingLocations, createSourceLocator, locateFinding } from '../../src/parser/source-map.js';
import type { Finding } from '../../src/rules/types.js';

const fixture = (name: string) => path.resolve(__dirname, '../fixtures', name);
const read = (name: string) => fs.readFileSync(fixture(name), 'utf8');

const base: Finding = {
  ruleId: 'ST-TEST',
  title: 'Test finding',
  severity: 'LOW',
  category: 'static',
  message: 'm',
  remediation: 'r',
};
const f = (over: Partial<Finding>): Finding => ({ ...base, ...over });

describe('source-map: JSON spec', () => {
  const locate = createSourceLocator(read('petstore-vulnerable.json'));

  it('maps operations to the method key line/column', () => {
    expect(locate(f({ path: '/pets', method: 'GET' }))).toEqual({ line: 51, column: 7 });
    expect(locate(f({ path: '/pets/{id}', method: 'GET' }))).toEqual({ line: 91, column: 7 });
    expect(locate(f({ path: '/admin/users', method: 'DELETE' }))).toEqual({ line: 119, column: 7 });
  });

  it('points at the parameter object when details.parameter is set', () => {
    expect(locate(f({ path: '/pets/{id}', method: 'GET', details: { parameter: 'id', in: 'path' } }))).toEqual({
      line: 94,
      column: 11,
    });
    expect(locate(f({ path: '/pets', method: 'GET', details: { parameter: 'limit' } }))).toEqual({
      line: 54,
      column: 11,
    });
  });

  it('points at requestBody for request body findings', () => {
    expect(
      locate(f({ path: '/pets', method: 'POST', title: 'Potential Mass Assignment Vulnerability in Request Body' }))
    ).toEqual({ line: 73, column: 9 });
  });

  it('falls back to path item, then paths key', () => {
    expect(locate(f({ path: '/pets', method: 'PATCH' }))).toEqual({ line: 50, column: 5 });
    expect(locate(f({ path: '/pets/{id}', method: 'GET', details: { parameter: 'missing' } }))).toEqual({
      line: 91,
      column: 7,
    });
    expect(locate(f({ path: '/does-not-exist', method: 'GET' }))).toEqual({ line: 49, column: 3 });
  });

  it('maps root-level findings to securitySchemes (static) or servers (dynamic)', () => {
    expect(locate(f({}))).toEqual({ line: 14, column: 5 });
    expect(locate(f({ category: 'dynamic' }))).toEqual({ line: 8, column: 3 });
  });
});

describe('source-map: YAML spec', () => {
  const text = read('petstore-vulnerable.yaml');

  it('maps operations and parameters to exact lines', () => {
    expect(locateFinding(text, f({ path: '/pets', method: 'GET' }))).toEqual({ line: 10, column: 5 });
    expect(locateFinding(text, f({ path: '/pets', method: 'GET', details: { parameter: 'limit', in: 'query' } }))).toEqual({
      line: 13,
      column: 11,
    });
    expect(locateFinding(text, f({ path: '/pets' }))).toEqual({ line: 9, column: 3 });
  });

  it('falls back to paths key and to line 1 for root findings without security blocks', () => {
    expect(locateFinding(text, f({ path: '/pets/{id}', method: 'GET' }))).toEqual({ line: 8, column: 1 });
    expect(locateFinding(text, f({}))).toEqual({ line: 1, column: 1 });
    expect(locateFinding(text, f({ category: 'dynamic' }))).toEqual({ line: 6, column: 1 });
  });
});

describe('source-map: robustness', () => {
  it('returns line 1 for unparseable or non-object documents', () => {
    expect(locateFinding('just a string', f({ path: '/x', method: 'GET' }))).toEqual({ line: 1, column: 1 });
    expect(locateFinding('{ "unterminated": ', f({ path: '/x', method: 'GET' }))).toEqual({ line: 1, column: 1 });
  });

  it('annotateFindingLocations skips URL specs and missing files', () => {
    const remote = [f({ path: '/pets', method: 'GET' })];
    annotateFindingLocations(remote, 'https://example.com/openapi.json');
    expect(remote[0].location).toBeUndefined();

    const missing = [f({ path: '/pets', method: 'GET' })];
    annotateFindingLocations(missing, fixture('nope.yaml'));
    expect(missing[0].location).toBeUndefined();
  });

  it('annotateFindingLocations fills location for local files', () => {
    const findings = [f({ path: '/pets/{id}', method: 'GET' })];
    annotateFindingLocations(findings, fixture('petstore-vulnerable.json'));
    expect(findings[0].location).toEqual({ line: 91, column: 7 });
  });
});
