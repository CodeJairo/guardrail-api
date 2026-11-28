import type { Finding, Severity, StaticContext, StaticRule } from '../types.js';
import { walkSchemaProperties } from './schema-walk.js';

export const TITLE_SSRF_INPUTS = 'SSRF-Prone URL Inputs in Operation';

/** Maximum number of entries listed in the finding's details. */
const MAX_LISTED_ENTRIES = 50;

/** String formats that declare the value is a URL/URI. */
const URL_FORMATS = new Set(['uri', 'url', 'uri-reference', 'iri', 'iri-reference']);

/**
 * Input names (compared case-insensitively, ignoring `_` and `-`) that almost always
 * carry a URL the server will fetch, call back or redirect to.
 */
const URL_NAMES = new Set([
  'url',
  'uri',
  'urls',
  'uris',
  'callback',
  'webhook',
  'webhooks',
  'redirect',
  'returnto',
  'feed',
  'endpoint',
]);

/** Names that hold a URL in some APIs and a cursor, id or label in many others (`next` is a pagination cursor). */
const AMBIGUOUS_NAMES = new Set(['next', 'target', 'dest', 'destination']);

/** Suffixes of URL-carrying names: imageUrl, callback_url, redirectUri, webhookUrls... */
const URL_NAME_SUFFIXES = ['url', 'uri', 'urls', 'uris'];

type MatchReason = 'format' | 'name';

export interface UrlInput {
  name: string;
  in: string;
  reason: MatchReason;
}

function normalizeName(name: string): string {
  return name.toLowerCase().replace(/[_-]/g, '');
}

function primaryType(schema: any): string | undefined {
  const t = schema?.type;
  if (Array.isArray(t)) return t.find((x) => x !== 'null');
  return typeof t === 'string' ? t : undefined;
}

function hasUrlFormat(schema: any): boolean {
  return typeof schema?.format === 'string' && URL_FORMATS.has(schema.format.toLowerCase());
}

function looksLikeUrl(value: unknown): boolean {
  return typeof value === 'string' && /^[a-z][a-z0-9+.-]*:\/\//i.test(value);
}

/** Evidence, besides the name, that an ambiguous input is a URL (example/default value or description). */
function hasUrlEvidence(schema: any, extra?: { description?: string; example?: unknown }): boolean {
  const description = `${schema?.description ?? ''} ${extra?.description ?? ''}`;
  return (
    looksLikeUrl(schema?.example) ||
    looksLikeUrl(schema?.default) ||
    looksLikeUrl(extra?.example) ||
    /\b(url|uri|link)s?\b/i.test(description)
  );
}

/**
 * Decides whether an input is URL-accepting. Fixed-value (enum/const), non-string
 * and readOnly inputs are never flagged.
 */
export function classifyUrlInput(
  name: string,
  schema: any,
  extra?: { description?: string; example?: unknown }
): MatchReason | undefined {
  if (!schema || typeof schema !== 'object') schema = {};
  if (schema.readOnly === true || schema.enum !== undefined || schema.const !== undefined) return undefined;

  const type = primaryType(schema);
  const scalar = type === 'array' ? schema.items ?? {} : schema;
  const scalarType = primaryType(scalar);
  if (scalarType !== undefined && scalarType !== 'string') return undefined;
  if (scalar.enum !== undefined || scalar.const !== undefined) return undefined;
  if (type !== undefined && type !== 'string' && type !== 'array') return undefined;

  if (hasUrlFormat(scalar)) return 'format';

  const normalized = normalizeName(name);
  if (URL_NAMES.has(normalized)) return 'name';
  if (URL_NAME_SUFFIXES.some((suffix) => normalized.length > suffix.length && normalized.endsWith(suffix))) {
    return 'name';
  }
  if (AMBIGUOUS_NAMES.has(normalized) && (hasUrlEvidence(scalar, extra) || hasUrlEvidence(schema, extra))) {
    return 'name';
  }
  return undefined;
}

function listNames(entries: UrlInput[], max = 10): string {
  const names = entries.slice(0, max).map((e) => `'${e.name}' (${e.in})`);
  return entries.length > max ? `${names.join(', ')} and ${entries.length - max} more` : names.join(', ');
}

export const ssrfParametersRule: StaticRule = {
  id: 'ST-006',
  name: 'SSRF-Prone Parameters',
  description:
    'Identifies operation inputs (parameters and request body properties) that accept URLs the server may fetch, call back or redirect to',
  defaultSeverity: 'MEDIUM',
  owasp: ['API7:2023'],
  run(context: StaticContext): Finding[] {
    const findings: Finding[] = [];

    for (const op of context.spec.operations) {
      const inputs: UrlInput[] = [];

      for (const param of op.parameters) {
        if (!param?.name) continue;
        const schema = param.schema ?? (param.type ? { type: param.type } : {});
        const reason = classifyUrlInput(param.name, schema, { description: param.description, example: param.example });
        if (reason) inputs.push({ name: param.name, in: param.in, reason });
      }

      const bodySchema = op.requestBody?.schema;
      if (bodySchema && typeof bodySchema === 'object') {
        walkSchemaProperties(bodySchema, ({ name, schema, path }) => {
          const reason = classifyUrlInput(name, schema);
          if (reason) inputs.push({ name: path, in: 'body', reason });
        });
      }

      if (inputs.length === 0) continue;

      const method = op.method.toUpperCase();
      const unauthenticated = !op.security || op.security.length === 0;
      // Anyone on the internet can make the server issue requests when the operation is public.
      const severity: Severity = unauthenticated ? 'HIGH' : 'MEDIUM';

      findings.push({
        ruleId: 'ST-006',
        title: TITLE_SSRF_INPUTS,
        severity,
        category: 'static',
        path: op.path,
        method,
        message:
          `${method} ${op.path} accepts ${inputs.length} URL-valued input(s): ${listNames(inputs)}. If the server fetches, ` +
          'calls back or redirects to these URLs, attackers can reach internal services or cloud metadata endpoints (SSRF) ' +
          'or send users to arbitrary sites (open redirect)' +
          (unauthenticated ? ', and the operation requires no authentication.' : '.'),
        remediation:
          'Validate URLs server-side against an allowlist of schemes and hosts, resolve the hostname and reject private, loopback ' +
          'and link-local addresses (e.g. 169.254.169.254), disable redirects when fetching, and only redirect to relative paths or known origins.',
        details: {
          count: inputs.length,
          inputs: inputs.slice(0, MAX_LISTED_ENTRIES),
          truncated: inputs.length > MAX_LISTED_ENTRIES,
        },
      });
    }

    return findings;
  },
};
