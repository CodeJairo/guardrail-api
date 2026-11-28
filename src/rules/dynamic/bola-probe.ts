import { createHash } from 'node:crypto';
import { buildEndpointUrl, describeNetworkError, isNetworkError } from '../../engine/http-client.js';
import { knownParameterSample, resolvePathParams } from '../../engine/sample-values.js';
import type { DynamicContext, DynamicRule, Finding, NormalizedOperation } from '../types.js';
import { fullUrl, isSuccess, maskHeaderValue, type ProbeResponse } from './helpers.js';

const RULE_ID = 'DY-005';

/** Statuses that show identity B was denied access to identity A's object. */
const DENIED_STATUSES = new Set([401, 403, 404]);

/** `id`, `_id`, `uuid`, `guid` and names ending in `Id`/`_id`/`Uuid` (userId, owner_id...). */
const IDENTITY_KEY = /^(_?id|uuid|guid)$|[a-z0-9](Id|ID|_id|Uuid|_uuid)$/;

/** Fields that legitimately differ between two reads of the same object. */
const VOLATILE_KEY =
  /^(timestamp|time|date|now|served_?at|generated_?at|request_?id|trace_?id|correlation_?id|span_?id|nonce|etag)$/i;

/** Common envelope keys whose value is the actual object (`{ "data": { "id": 1 } }`). */
const ENVELOPE_KEYS = ['data', 'result', 'item', 'resource'];

const isPlainObject = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v);

function unwrapEnvelope(body: unknown): unknown {
  if (!isPlainObject(body)) return body;
  const keys = Object.keys(body);
  for (const key of ENVELOPE_KEYS) {
    if (isPlainObject(body[key]) && keys.length <= 3) return body[key];
  }
  return body;
}

function identityFields(body: unknown): Record<string, string> {
  const fields: Record<string, string> = {};
  const target = unwrapEnvelope(body);
  if (!isPlainObject(target)) return fields;
  for (const [key, value] of Object.entries(target)) {
    if (IDENTITY_KEY.test(key) && (typeof value === 'string' || typeof value === 'number')) {
      fields[key] = String(value);
    }
  }
  return fields;
}

function normalize(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(normalize);
  if (isPlainObject(value)) {
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(value).sort()) {
      if (!VOLATILE_KEY.test(key)) out[key] = normalize(value[key]);
    }
    return out;
  }
  return typeof value === 'string' ? value.trim() : value;
}

function bodyHash(body: unknown): string {
  return createHash('sha256').update(JSON.stringify(normalize(body)) ?? '').digest('hex').slice(0, 16);
}

function isEmptyBody(body: unknown): boolean {
  if (body === undefined || body === null) return true;
  if (typeof body === 'string') return body.trim() === '';
  if (Array.isArray(body)) return body.length === 0;
  if (isPlainObject(body)) return Object.keys(body).length === 0;
  return false;
}

type Comparison =
  | { comparable: false; reason: string }
  | { comparable: true; equivalent: boolean; matchedBy: 'identity-fields' | 'body-hash'; identity?: Record<string, string> };

/**
 * Decides whether identity B received the same object as identity A. Identity
 * fields (`id`, `userId`...) are compared when A's body has them, because other
 * fields may legitimately change between reads; otherwise a normalized body hash
 * (sorted keys, volatile fields such as timestamps removed) is compared.
 */
export function compareBodies(bodyA: unknown, bodyB: unknown): Comparison {
  if (isEmptyBody(bodyA)) {
    return { comparable: false, reason: 'identity A received an empty body, nothing to compare' };
  }
  const idsA = identityFields(bodyA);
  if (Object.keys(idsA).length > 0) {
    const idsB = identityFields(bodyB);
    const equivalent = Object.entries(idsA).every(([k, v]) => idsB[k] === v);
    return { comparable: true, equivalent, matchedBy: 'identity-fields', identity: idsA };
  }
  return { comparable: true, equivalent: bodyHash(bodyA) === bodyHash(bodyB), matchedBy: 'body-hash' };
}

/** Values known to belong to identity A for every path parameter (undefined if none is known). */
function knownResourceIds(
  op: NormalizedOperation,
  overrides: Record<string, string> = {}
): Record<string, string> | undefined {
  const declared = new Map(op.parameters.filter((p) => p.in === 'path').map((p) => [p.name, p] as const));
  const known: Record<string, string> = {};
  for (const match of op.path.matchAll(/\{([a-zA-Z0-9_.-]+)\}/g)) {
    const value = knownParameterSample(match[1], declared.get(match[1]), overrides);
    if (value !== undefined) known[match[1]] = value;
  }
  return Object.keys(known).length > 0 ? known : undefined;
}

function reproductionCommand(url: string, headers: Record<string, string>): string {
  const headerFlags = Object.entries(headers)
    .map(([name, value]) => ` -H "${name}: ${maskHeaderValue(name, value)}"`)
    .join('');
  return `curl -i -X GET "${url}"${headerFlags}`;
}

export const bolaProbeRule: DynamicRule = {
  id: RULE_ID,
  name: 'Broken Object Level Authorization (BOLA/IDOR)',
  description:
    "Requests objects owned by the primary identity with a second identity's credentials and reports endpoints that return the same object to both",
  defaultSeverity: 'CRITICAL',
  owasp: ['API1:2023'],
  async run(context: DynamicContext): Promise<Finding[]> {
    const findings: Finding[] = [];
    const { spec, client } = context;
    const secondaryHeaders = context.secondaryHeaders ?? {};

    if (Object.keys(secondaryHeaders).length === 0) {
      context.reportRuleSkipped?.({
        ruleId: RULE_ID,
        reason: 'no secondary identity configured',
        hint: 'set --auth-b (or "secondaryHeaders" in .guardrailrc.json) to test BOLA',
      });
      return findings;
    }

    // Object-level endpoints: secured GET operations addressed by a path parameter
    const candidates = spec.operations.filter(
      (op) => op.method === 'get' && (op.security?.length ?? 0) > 0 && /\{[^}]+\}/.test(op.path)
    );

    for (const op of candidates) {
      const method = op.method.toUpperCase();
      const inconclusive = (reason: string, statusCode?: number) =>
        context.reportInconclusive?.({
          ruleId: RULE_ID,
          method,
          path: op.path,
          reason,
          ...(statusCode !== undefined && { statusCode }),
        });

      const resourceIds = knownResourceIds(op, context.pathParams);
      if (!resourceIds) {
        inconclusive('no known resource ID owned by identity A (set pathParams or a spec example)');
        continue;
      }
      const url = buildEndpointUrl(op.path, { ...resolvePathParams(op, context.pathParams), ...resourceIds });

      let resA: ProbeResponse;
      let resB: ProbeResponse;
      try {
        resA = await client.request({ method: 'get', url });
        if (!isSuccess(resA.status)) {
          inconclusive(`identity A got HTTP ${resA.status}`, resA.status);
          continue;
        }
        // B's headers replace A's credential headers; non-credential headers are kept
        resB = await client.request({ method: 'get', url, withoutCredentials: true, headers: secondaryHeaders });
      } catch (err) {
        if (!isNetworkError(err)) throw err;
        inconclusive(`network error: ${describeNetworkError(err)}`);
        continue;
      }

      if (DENIED_STATUSES.has(resB.status)) continue; // properly protected
      if (!isSuccess(resB.status)) {
        inconclusive(`identity B got HTTP ${resB.status}`, resB.status);
        continue;
      }

      const comparison = compareBodies(resA.data, resB.data);
      if (!comparison.comparable) {
        inconclusive(comparison.reason, resA.status);
        continue;
      }
      if (!comparison.equivalent) continue; // B got its own (different) data

      findings.push({
        ruleId: RULE_ID,
        title: 'Broken Object Level Authorization (BOLA/IDOR)',
        severity: 'CRITICAL',
        category: 'dynamic',
        path: op.path,
        method,
        message:
          `${method} ${op.path} returned the object of identity A (${Object.entries(resourceIds)
            .map(([k, v]) => `${k}=${v}`)
            .join(', ')}) to identity B: both got HTTP 2xx (A: ${resA.status}, B: ${resB.status}) with the same ` +
          (comparison.matchedBy === 'identity-fields' ? 'object identity fields.' : 'response body.'),
        remediation:
          'Check on every request that the authenticated user owns (or is allowed to access) the object identified ' +
          'by the path parameter, typically by scoping the lookup to the caller (e.g. WHERE id = ? AND owner_id = ?), ' +
          'and answer 403/404 otherwise. If this object is intentionally shared between users, suppress the finding.',
        reproduction: reproductionCommand(fullUrl(context.targetUrl, url), secondaryHeaders),
        details: {
          resourceIds,
          statusA: resA.status,
          statusB: resB.status,
          matchedBy: comparison.matchedBy,
          ...(comparison.identity && { identityFields: comparison.identity }),
          identityBHeaders: Object.keys(secondaryHeaders),
        },
      });
    }

    return findings;
  },
};
