import { SEVERITY_LEVELS, type Severity } from '../rules/types.js';
import { findRuleById } from '../rules/registry.js';
import type { GuardrailConfig } from './loader.js';

/**
 * Validates and normalizes a parsed `.guardrailrc.json`. Collects every problem
 * (not just the first) so users can fix the whole file in one go. Severities are
 * normalized to upper case and numeric `pathParams` are coerced to strings.
 *
 * Keep in sync with `schema/guardrailrc.schema.json` (a test enforces the key set).
 */
export const KNOWN_CONFIG_KEYS = [
  '$schema',
  'failOn',
  'targetUrl',
  'timeout',
  'customHeaders',
  'allowDestructive',
  'credentialHeaders',
  'baseline',
  'pathParams',
  'secondaryHeaders',
  'ignore',
  'rules',
] as const;

const KNOWN_IGNORE_KEYS = ['endpoints', 'rules'];
const SEVERITIES = Object.keys(SEVERITY_LEVELS) as Severity[];

export class ConfigValidationError extends Error {
  constructor(
    public readonly source: string,
    public readonly problems: string[]
  ) {
    super(
      `Invalid configuration (${source}):\n` + problems.map((p) => `  - ${p}`).join('\n')
    );
    this.name = 'ConfigValidationError';
  }
}

const isPlainObject = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v);

/** Closest known key, to turn typos like `failon` into a helpful hint. */
function suggest(key: string, candidates: readonly string[]): string {
  const lower = key.toLowerCase();
  const match = candidates.find(
    (c) => c.toLowerCase() === lower || c.toLowerCase().startsWith(lower.slice(0, 4))
  );
  return match ? ` Did you mean '${match}'?` : '';
}

function checkUnknownKeys(
  obj: Record<string, unknown>,
  known: readonly string[],
  prefix: string,
  problems: string[]
): void {
  for (const key of Object.keys(obj)) {
    if (!known.includes(key)) {
      problems.push(`Unknown option '${prefix}${key}'.${suggest(key, known)}`);
    }
  }
}

function checkStringArray(value: unknown, name: string, problems: string[]): string[] | undefined {
  if (value === undefined) return undefined;
  if (!Array.isArray(value) || value.some((v) => typeof v !== 'string')) {
    problems.push(`'${name}' must be an array of strings.`);
    return undefined;
  }
  return value;
}

function checkStringMap(
  value: unknown,
  name: string,
  problems: string[],
  allowNumbers = false
): Record<string, string> | undefined {
  if (value === undefined) return undefined;
  if (!isPlainObject(value)) {
    problems.push(`'${name}' must be an object of key/value pairs.`);
    return undefined;
  }
  const result: Record<string, string> = {};
  for (const [k, v] of Object.entries(value)) {
    if (typeof v === 'string' || (allowNumbers && typeof v === 'number' && Number.isFinite(v))) {
      result[k] = String(v);
    } else {
      problems.push(`'${name}.${k}' must be a string${allowNumbers ? ' or number' : ''}.`);
    }
  }
  return result;
}

function checkRuleId(ruleId: string, where: string, problems: string[]): void {
  if (!findRuleById(ruleId.toUpperCase())) {
    problems.push(`Unknown rule '${ruleId}' in '${where}'.`);
  }
}

export function validateConfig(raw: unknown, source = 'config'): GuardrailConfig {
  const problems: string[] = [];

  if (!isPlainObject(raw)) {
    throw new ConfigValidationError(source, ['The configuration must be a JSON object.']);
  }

  checkUnknownKeys(raw, KNOWN_CONFIG_KEYS, '', problems);
  const config: GuardrailConfig = {};

  if (raw.failOn !== undefined) {
    const value = typeof raw.failOn === 'string' ? raw.failOn.toUpperCase() : '';
    if (SEVERITIES.includes(value as Severity)) {
      config.failOn = value as Severity;
    } else {
      problems.push(`'failOn' must be one of: ${SEVERITIES.map((s) => s.toLowerCase()).join(', ')}.`);
    }
  }

  if (raw.targetUrl !== undefined) {
    let valid = false;
    if (typeof raw.targetUrl === 'string') {
      try {
        valid = ['http:', 'https:'].includes(new URL(raw.targetUrl).protocol);
      } catch {
        valid = false;
      }
    }
    if (valid) config.targetUrl = raw.targetUrl as string;
    else problems.push(`'targetUrl' must be an absolute http(s) URL.`);
  }

  if (raw.timeout !== undefined) {
    if (typeof raw.timeout === 'number' && Number.isInteger(raw.timeout) && raw.timeout > 0) {
      config.timeout = raw.timeout;
    } else {
      problems.push(`'timeout' must be a positive integer (milliseconds).`);
    }
  }

  if (raw.allowDestructive !== undefined) {
    if (typeof raw.allowDestructive === 'boolean') config.allowDestructive = raw.allowDestructive;
    else problems.push(`'allowDestructive' must be a boolean.`);
  }

  if (raw.baseline !== undefined) {
    if (typeof raw.baseline === 'string' && raw.baseline.trim() !== '') config.baseline = raw.baseline;
    else problems.push(`'baseline' must be a non-empty file path.`);
  }

  const customHeaders = checkStringMap(raw.customHeaders, 'customHeaders', problems);
  if (customHeaders) config.customHeaders = customHeaders;

  const secondaryHeaders = checkStringMap(raw.secondaryHeaders, 'secondaryHeaders', problems);
  if (secondaryHeaders) config.secondaryHeaders = secondaryHeaders;

  const pathParams = checkStringMap(raw.pathParams, 'pathParams', problems, true);
  if (pathParams) config.pathParams = pathParams;

  const credentialHeaders = checkStringArray(raw.credentialHeaders, 'credentialHeaders', problems);
  if (credentialHeaders) config.credentialHeaders = credentialHeaders;

  if (raw.ignore !== undefined) {
    if (!isPlainObject(raw.ignore)) {
      problems.push(`'ignore' must be an object with 'endpoints' and/or 'rules'.`);
    } else {
      checkUnknownKeys(raw.ignore, KNOWN_IGNORE_KEYS, 'ignore.', problems);
      const endpoints = checkStringArray(raw.ignore.endpoints, 'ignore.endpoints', problems);
      const rules = checkStringArray(raw.ignore.rules, 'ignore.rules', problems);
      rules?.forEach((r) => checkRuleId(r, 'ignore.rules', problems));
      config.ignore = {
        ...(endpoints && { endpoints }),
        ...(rules && { rules: rules.map((r) => r.toUpperCase()) }),
      };
    }
  }

  if (raw.rules !== undefined) {
    if (!isPlainObject(raw.rules)) {
      problems.push(`'rules' must be an object mapping rule IDs to a severity or 'off'.`);
    } else {
      const rules: NonNullable<GuardrailConfig['rules']> = {};
      for (const [ruleId, value] of Object.entries(raw.rules)) {
        checkRuleId(ruleId, 'rules', problems);
        const normalized = typeof value === 'string' ? value.trim().toUpperCase() : '';
        if (normalized === 'OFF') {
          rules[ruleId.toUpperCase()] = 'off';
        } else if (SEVERITIES.includes(normalized as Severity)) {
          rules[ruleId.toUpperCase()] = normalized as Severity;
        } else {
          problems.push(
            `'rules.${ruleId}' must be 'off' or one of: ${SEVERITIES.map((s) => s.toLowerCase()).join(', ')}.`
          );
        }
      }
      config.rules = rules;
    }
  }

  if (problems.length > 0) {
    throw new ConfigValidationError(source, problems);
  }
  return config;
}
