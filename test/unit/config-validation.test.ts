import fs from 'node:fs';
import path from 'node:path';
import { describe, it, expect } from 'vitest';
import { ConfigValidationError, KNOWN_CONFIG_KEYS, validateConfig } from '../../src/config/validate.js';
import { getDynamicRules, getStaticRules } from '../../src/rules/registry.js';

const schema = JSON.parse(
  fs.readFileSync(path.resolve(__dirname, '../../schema/guardrailrc.schema.json'), 'utf-8')
);

function problemsOf(raw: unknown): string[] {
  try {
    validateConfig(raw);
  } catch (err) {
    if (err instanceof ConfigValidationError) return err.problems;
    throw err;
  }
  return [];
}

describe('Config validation', () => {
  it('accepts a full valid config and normalizes it', () => {
    const config = validateConfig({
      $schema: './node_modules/guardrail-api/schema/guardrailrc.schema.json',
      failOn: 'high',
      targetUrl: 'https://staging.example.com',
      timeout: 8000,
      customHeaders: { 'X-Internal-Audit': 'true' },
      allowDestructive: false,
      credentialHeaders: ['X-Auth-Token'],
      baseline: '.guardrail-baseline.json',
      pathParams: { userId: 42, slug: 'demo' },
      secondaryHeaders: { Authorization: 'Bearer token-of-user-b' },
      ignore: { endpoints: ['/health', '/admin/**'], rules: ['st-002', 'dy-005'] },
      rules: { 'dy-002': 'low', 'ST-003': 'off' },
    });

    expect(config.failOn).toBe('HIGH');
    expect(config.pathParams).toEqual({ userId: '42', slug: 'demo' });
    expect(config.ignore?.rules).toEqual(['ST-002', 'DY-005']);
    expect(config.secondaryHeaders).toEqual({ Authorization: 'Bearer token-of-user-b' });
    expect(config.rules).toEqual({ 'DY-002': 'LOW', 'ST-003': 'off' });
  });

  it('reports every problem at once, with typo hints', () => {
    const problems = problemsOf({
      failon: 'high',
      failOn: 'urgent',
      timeout: '5000',
      targetUrl: 'staging.example.com',
      allowDestructive: 'yes',
      ignore: { endpoint: ['/health'], rules: ['ST-999'] },
      rules: { 'ST-002': 'loud' },
      pathParams: { id: { nested: true } },
      secondaryHeaders: { Authorization: 42 },
    });

    expect(problems).toEqual(
      expect.arrayContaining([
        "Unknown option 'failon'. Did you mean 'failOn'?",
        expect.stringContaining("'failOn' must be one of"),
        expect.stringContaining("'timeout' must be a positive integer"),
        expect.stringContaining("'targetUrl' must be an absolute http(s) URL"),
        expect.stringContaining("'allowDestructive' must be a boolean"),
        "Unknown option 'ignore.endpoint'. Did you mean 'endpoints'?",
        "Unknown rule 'ST-999' in 'ignore.rules'.",
        expect.stringContaining("'rules.ST-002' must be 'off' or one of"),
        expect.stringContaining("'pathParams.id' must be a string or number"),
        "'secondaryHeaders.Authorization' must be a string.",
      ])
    );
    expect(problems.length).toBe(10);
  });

  it('rejects non-object configs', () => {
    expect(problemsOf([])).toEqual(['The configuration must be a JSON object.']);
  });

  it('JSON schema stays in sync with the validator and rule registry', () => {
    expect(Object.keys(schema.properties).sort()).toEqual([...KNOWN_CONFIG_KEYS].sort());

    const ruleIds = [...getStaticRules(), ...getDynamicRules()].map((r) => r.id).sort();
    expect([...schema.properties.rules.propertyNames.enum].sort()).toEqual(ruleIds);
    expect([...schema.properties.ignore.properties.rules.items.enum].sort()).toEqual(ruleIds);
  });
});
