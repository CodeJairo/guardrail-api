import { describe, it, expect } from 'vitest';
import {
  DEFAULT_SAMPLE_VALUE,
  SAMPLE_UUID,
  resolveParameterSample,
  resolvePathParams,
  sampleValueFromSchema,
} from '../../src/engine/sample-values.js';
import type { NormalizedParameter } from '../../src/rules/types.js';

const param = (overrides: Partial<NormalizedParameter>): NormalizedParameter => ({
  name: 'id',
  in: 'path',
  required: true,
  ...overrides,
});

describe('Path parameter sample values', () => {
  const fullyDocumented = param({
    example: 'param-example',
    examples: { first: { value: 'param-examples' } },
    schema: { type: 'integer', example: 7, default: 9, enum: [11, 12] },
  });

  it('prefers user-supplied config values over everything in the spec', () => {
    expect(resolveParameterSample('id', fullyDocumented, { id: 'from-config' })).toBe('from-config');
  });

  it('then uses parameter example, then parameter examples', () => {
    expect(resolveParameterSample('id', fullyDocumented)).toBe('param-example');
    expect(resolveParameterSample('id', { ...fullyDocumented, example: undefined })).toBe('param-examples');
  });

  it('then uses schema example, examples[0], default, enum[0] in that order', () => {
    expect(sampleValueFromSchema({ type: 'integer', example: 7, examples: [8], default: 9, enum: [11] })).toBe('7');
    expect(sampleValueFromSchema({ type: 'integer', examples: [8], default: 9, enum: [11] })).toBe('8');
    expect(sampleValueFromSchema({ type: 'integer', default: 9, enum: [11] })).toBe('9');
    expect(sampleValueFromSchema({ type: 'string', enum: ['active', 'archived'] })).toBe('active');
  });

  it('falls back to type/format based values', () => {
    expect(resolveParameterSample('id', param({ schema: { type: 'integer' } }))).toBe('1');
    expect(resolveParameterSample('id', param({ schema: { type: 'integer', minimum: 100 } }))).toBe('100');
    expect(
      resolveParameterSample('id', param({ schema: { type: 'integer', minimum: 0, exclusiveMinimum: true } }))
    ).toBe('1');
    expect(resolveParameterSample('id', param({ schema: { type: 'number', exclusiveMinimum: 5 } }))).toBe('6');
    expect(resolveParameterSample('id', param({ schema: { type: 'string', format: 'uuid' } }))).toBe(SAMPLE_UUID);
    expect(resolveParameterSample('id', param({ schema: { type: 'string' } }))).toBe('test');
    expect(resolveParameterSample('id', param({ schema: { type: 'string', minLength: 6 } }))).toBe('testxx');
    expect(resolveParameterSample('id', param({ schema: { type: ['integer', 'null'] } }))).toBe('1');
    expect(resolveParameterSample('id', param({ schema: { type: 'boolean' } }))).toBe('true');
    expect(resolveParameterSample('id', undefined)).toBe(DEFAULT_SAMPLE_VALUE);
  });

  it('produces a syntactically valid UUID', () => {
    expect(SAMPLE_UUID).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
  });

  it('resolves every template variable of an operation, including undeclared ones', () => {
    const values = resolvePathParams(
      {
        path: '/orgs/{orgId}/users/{userId}/{undeclared}',
        parameters: [
          param({ name: 'orgId', schema: { type: 'string', format: 'uuid' } }),
          param({ name: 'userId', schema: { type: 'integer' } }),
          param({ name: 'limit', in: 'query', schema: { type: 'integer', example: 50 } }),
        ],
      },
      { userId: '42' }
    );
    expect(values).toEqual({ orgId: SAMPLE_UUID, userId: '42', undeclared: '1' });
  });
});
