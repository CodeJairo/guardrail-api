import { buildEndpointUrl, isNetworkError } from '../../engine/http-client.js';
import { resolvePathParams } from '../../engine/sample-values.js';
import type { DynamicContext, DynamicRule, Finding, NormalizedOperation } from '../types.js';
import { hasJsonBody, isSuccess } from './helpers.js';

const RULE_ID = 'DY-006';
const MAX_DEPTH = 12;
const MAX_ARRAY_ITEMS = 25;
const MAX_REPORTED_PATHS = 50;

const isPlainObject = (v: unknown): v is Record<string, any> =>
  typeof v === 'object' && v !== null && !Array.isArray(v);

/** Name tokens (camelCase / snake_case / kebab-case split) that suggest sensitive data. */
const SENSITIVE_TOKENS = new Set([
  'password', 'passwd', 'pwd', 'passphrase', 'secret', 'token', 'hash', 'hashed', 'salt',
  'ssn', 'cvv', 'cvc', 'otp', 'totp', 'mfa', 'apikey', 'internal', 'pin',
]);
const SENSITIVE_PAIRS = new Set([
  'api key', 'private key', 'access key', 'secret key', 'credit card', 'card number',
  'social security', 'session id', 'tax id', 'bank account',
]);
/** Substrings caught even in all-lower-case names such as `passwordhash`. */
const SENSITIVE_SUBSTRINGS = ['password', 'passwd', 'secret', 'apikey', 'privatekey', 'accesstoken', 'refreshtoken'];

/** Well-known non-secret names that would otherwise match (pagination tokens). */
const NOT_SENSITIVE = /^(next|prev(ious)?)?[_-]?(page|continuation|cursor|sync)[_-]?token$/i;

export function isSensitivePropertyName(name: string): boolean {
  if (NOT_SENSITIVE.test(name)) return false;
  const tokens = name
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
  if (tokens.some((t) => SENSITIVE_TOKENS.has(t))) return true;
  for (let i = 0; i < tokens.length - 1; i++) {
    if (SENSITIVE_PAIRS.has(`${tokens[i]} ${tokens[i + 1]}`)) return true;
  }
  const flat = name.toLowerCase().replace(/[^a-z0-9]/g, '');
  return SENSITIVE_SUBSTRINGS.some((s) => flat.includes(s));
}

/** Documented JSON schema of the response for `status` (exact code, then `2XX`). */
export function documentedResponseSchema(op: NormalizedOperation, status: number): any {
  const responses = op.responses;
  if (!isPlainObject(responses)) return undefined;
  const key = Object.keys(responses).find((k) => k === String(status)) ??
    Object.keys(responses).find((k) => k.toUpperCase() === `${String(status)[0]}XX`);
  const response = key ? responses[key] : undefined;
  if (!isPlainObject(response)) return undefined;

  // Swagger 2.0
  if (response.schema) return response.schema;
  // OpenAPI 3.x: application/json, then any +json / */* media type
  const content = response.content;
  if (!isPlainObject(content)) return undefined;
  const mediaType =
    Object.keys(content).find((m) => m.toLowerCase().split(';')[0].trim() === 'application/json') ??
    Object.keys(content).find((m) => /json/i.test(m)) ??
    Object.keys(content).find((m) => m === '*/*');
  return mediaType ? content[mediaType]?.schema : undefined;
}

interface ObjectView {
  /** Declared properties (union over allOf/oneOf/anyOf branches). */
  properties: Map<string, any[]>;
  patterns: Array<{ regex: RegExp; schema: any }>;
  /** `true` (open), a schema for extra values, or undefined/false (closed if properties are declared). */
  additional: true | any[] | undefined;
}

/**
 * Collects what an (optionally composed) schema declares for objects. Composition
 * is treated as a union: a property declared in any branch counts as documented.
 */
function objectView(schema: any, view: ObjectView = { properties: new Map(), patterns: [], additional: undefined }, depth = 0): ObjectView {
  if (!isPlainObject(schema) || depth > MAX_DEPTH) return view;
  if (isPlainObject(schema.properties)) {
    for (const [name, sub] of Object.entries(schema.properties)) {
      view.properties.set(name, [...(view.properties.get(name) ?? []), sub]);
    }
  }
  if (isPlainObject(schema.patternProperties)) {
    for (const [pattern, sub] of Object.entries(schema.patternProperties)) {
      try {
        view.patterns.push({ regex: new RegExp(pattern, 'u'), schema: sub });
      } catch {
        // Invalid pattern: ignore it
      }
    }
  }
  if (schema.additionalProperties === true) {
    view.additional = true;
  } else if (isPlainObject(schema.additionalProperties) && view.additional !== true) {
    view.additional = [...(view.additional ?? []), schema.additionalProperties];
  }
  for (const key of ['allOf', 'oneOf', 'anyOf']) {
    if (Array.isArray(schema[key])) {
      for (const sub of schema[key]) objectView(sub, view, depth + 1);
    }
  }
  return view;
}

function itemSchemas(schema: any, depth = 0): any[] {
  if (!isPlainObject(schema) || depth > MAX_DEPTH) return [];
  const result: any[] = [];
  if (schema.items !== undefined) result.push(...(Array.isArray(schema.items) ? schema.items : [schema.items]));
  if (Array.isArray(schema.prefixItems)) result.push(...schema.prefixItems);
  for (const key of ['allOf', 'oneOf', 'anyOf']) {
    if (Array.isArray(schema[key])) {
      for (const sub of schema[key]) result.push(...itemSchemas(sub, depth + 1));
    }
  }
  return result;
}

/** Schema that is a union of several candidate schemas for one value. */
const unionOf = (schemas: any[]): any => (schemas.length === 1 ? schemas[0] : { anyOf: schemas });

function childPath(parent: string, key: string): string {
  return /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(key) ? `${parent}.${key}` : `${parent}[${JSON.stringify(key)}]`;
}

/**
 * Walks a response value against its documented schema and collects JSON paths
 * of properties that the schema does not declare. Rule for objects:
 *   - extra keys are reported only when the schema (or a composed branch) declares `properties`;
 *   - `additionalProperties: true`, a schema in `additionalProperties`, or a matching
 *     `patternProperties` entry make extra keys documented;
 *   - schemas without `properties` (free-form objects) are not checked.
 */
export function findUndocumentedProperties(value: unknown, schema: any, path = '$', out = new Set<string>(), depth = 0): Set<string> {
  if (!isPlainObject(schema) || depth > MAX_DEPTH || out.size >= MAX_REPORTED_PATHS) return out;

  if (Array.isArray(value)) {
    const items = itemSchemas(schema);
    if (items.length === 0) return out;
    for (const element of value.slice(0, MAX_ARRAY_ITEMS)) {
      findUndocumentedProperties(element, unionOf(items), `${path}[*]`, out, depth + 1);
    }
    return out;
  }

  if (!isPlainObject(value)) return out;

  const view = objectView(schema);
  const declaresProperties = view.properties.size > 0;
  for (const [key, child] of Object.entries(value)) {
    const next = childPath(path, key);
    const declared = view.properties.get(key);
    if (declared) {
      findUndocumentedProperties(child, unionOf(declared), next, out, depth + 1);
      continue;
    }
    const pattern = view.patterns.find((p) => p.regex.test(key));
    if (pattern) {
      findUndocumentedProperties(child, pattern.schema, next, out, depth + 1);
    } else if (Array.isArray(view.additional)) {
      findUndocumentedProperties(child, unionOf(view.additional), next, out, depth + 1);
    } else if (view.additional !== true && declaresProperties) {
      out.add(next);
    }
    if (out.size >= MAX_REPORTED_PATHS) break;
  }
  return out;
}

/** Last property name of a JSON path such as `$.items[*].passwordHash` or `$["x-y"]`. */
function lastPropertyName(jsonPath: string): string {
  const quoted = /\[("(?:[^"\\]|\\.)*")\]$/.exec(jsonPath);
  if (quoted) return JSON.parse(quoted[1]);
  return jsonPath.slice(jsonPath.lastIndexOf('.') + 1);
}

export const undocumentedResponsePropertiesRule: DynamicRule = {
  id: RULE_ID,
  name: 'Undocumented Response Properties (Excessive Data Exposure)',
  description:
    'Compares 2xx JSON responses with the documented response schema and reports properties the API returns but does not document, especially sensitive-looking ones',
  defaultSeverity: 'LOW',
  owasp: ['API3:2023'],
  async run(context: DynamicContext): Promise<Finding[]> {
    const findings: Finding[] = [];
    const { spec, client } = context;

    for (const op of spec.operations.filter((o) => o.method === 'get')) {
      const url = buildEndpointUrl(op.path, resolvePathParams(op, context.pathParams));
      let res;
      try {
        res = await client.request({ method: 'get', url });
      } catch (err) {
        // Network dropouts are tracked in the client request stats
        if (!isNetworkError(err)) throw err;
        continue;
      }
      if (!isSuccess(res.status) || !hasJsonBody(res)) continue;

      const schema = documentedResponseSchema(op, res.status);
      if (!schema) continue;

      const undocumented = [...findUndocumentedProperties(res.data, schema)];
      if (undocumented.length === 0) continue;
      const sensitive = undocumented.filter((p) => isSensitivePropertyName(lastPropertyName(p)));
      const method = op.method.toUpperCase();

      findings.push({
        ruleId: RULE_ID,
        title:
          sensitive.length > 0
            ? 'Sensitive Undocumented Properties in Response'
            : 'Undocumented Properties in Response',
        severity: sensitive.length > 0 ? 'HIGH' : 'LOW',
        category: 'dynamic',
        path: op.path,
        method,
        message:
          `${method} ${op.path} (HTTP ${res.status}) returned ${undocumented.length} propert${undocumented.length === 1 ? 'y' : 'ies'} ` +
          `not declared in the documented response schema: ${undocumented.slice(0, 10).join(', ')}` +
          (undocumented.length > 10 ? ', …' : '') +
          (sensitive.length > 0 ? `. Sensitive-looking: ${sensitive.join(', ')}.` : '.'),
        remediation:
          'Serialize responses through an explicit allow-list (DTO / response schema) instead of returning internal ' +
          'objects, and remove secrets, hashes and internal identifiers. If a property is meant to be public, document it in the response schema.',
        reproduction: `curl -i -X ${method} "${context.targetUrl.replace(/\/+$/, '')}${url}"`,
        details: {
          statusCode: res.status,
          undocumentedProperties: undocumented,
          sensitiveProperties: sensitive,
        },
      });
    }

    return findings;
  },
};
