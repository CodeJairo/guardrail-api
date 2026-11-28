import { toJsonPointer } from '../../parser/source-map.js';
import type { Finding, Severity, StaticContext, StaticRule } from '../types.js';

export const TITLE_SECRET_IN_EXAMPLE = 'Credential-Like Value in Specification Example';

/** Keywords whose value is sample data rather than API description. */
const EXAMPLE_KEYWORDS = new Set(['example', 'examples', 'default']);

/**
 * Keys whose children are user-chosen names, not keywords: a property called
 * `default`, the `default` response, a schema named `example`...
 */
const NAME_MAP_KEYS = new Set([
  'properties',
  'patternProperties',
  'definitions',
  'schemas',
  'parameters',
  'responses',
  'requestBodies',
  'headers',
  'securitySchemes',
  'securityDefinitions',
  'links',
  'callbacks',
  'paths',
  'webhooks',
  'variables',
  'encoding',
  'content',
]);

const HTTP_METHODS = new Set(['get', 'post', 'put', 'delete', 'patch', 'options', 'head', 'trace']);

/** Field names (case-insensitive, ignoring `_`/`-`) whose example value is a credential. */
const CREDENTIAL_NAMES = new Set([
  'password',
  'passwd',
  'pwd',
  'passphrase',
  'secret',
  'clientsecret',
  'apisecret',
  'secretkey',
  'token',
  'accesstoken',
  'refreshtoken',
  'idtoken',
  'authtoken',
  'apitoken',
  'sessiontoken',
  'apikey',
  'xapikey',
  'privatekey',
  'accesskey',
  'secretaccesskey',
  'authorization',
  'credential',
  'credentials',
]);
const CREDENTIAL_SUFFIXES = ['password', 'secret', 'token', 'apikey'];

/** Substrings that mark a value as a documentation placeholder, not a real secret. */
const PLACEHOLDER_MARKERS = [
  'example',
  'sample',
  'placeholder',
  'your',
  'changeme',
  'change_me',
  'change-me',
  'dummy',
  'fake',
  'redacted',
  'xxxx',
  '****',
  '...',
  '<',
  '>',
  '{{',
  '${',
  'lorem',
  'insert',
  'replace',
  'todo',
];

/** Extra words that only disqualify generic (name-based) matches, which have no format to rely on. */
const GENERIC_PLACEHOLDER_WORDS = ['test', 'password', 'secret', 'token', 'string', 'demo', 'qwerty', 'letmein', 'admin'];

type SecretKind =
  | 'private-key'
  | 'aws-access-key'
  | 'github-token'
  | 'slack-token'
  | 'stripe-live-key'
  | 'jwt'
  | 'bearer-token'
  | 'generic-credential';

interface SecretMatch {
  kind: SecretKind;
  label: string;
  severity: Severity;
  secret: string;
}

interface Detector {
  kind: SecretKind;
  label: string;
  severity: Severity;
  pattern: RegExp;
  /** Extra check on the whole match (false = not a secret). The secret is capture group 1 when present. */
  accept?: (secret: string) => boolean;
}

/** Ordered by severity: the first matching detector wins. */
const DETECTORS: Detector[] = [
  {
    kind: 'private-key',
    label: 'PEM private key',
    severity: 'CRITICAL',
    pattern: /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----\s*[A-Za-z0-9+/=\s]{64,}/,
  },
  { kind: 'aws-access-key', label: 'AWS access key ID', severity: 'HIGH', pattern: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/ },
  {
    kind: 'github-token',
    label: 'GitHub token',
    severity: 'HIGH',
    pattern: /\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b/,
  },
  { kind: 'slack-token', label: 'Slack token', severity: 'HIGH', pattern: /\bxox[abposr]-[A-Za-z0-9-]{10,}/ },
  { kind: 'stripe-live-key', label: 'Stripe live secret key', severity: 'HIGH', pattern: /\b[sr]k_live_[A-Za-z0-9]{20,}\b/ },
  {
    kind: 'jwt',
    label: 'JSON Web Token',
    severity: 'MEDIUM',
    pattern: /\beyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{16,}/,
    accept: isRealisticJwt,
  },
  {
    kind: 'bearer-token',
    label: 'Bearer token',
    severity: 'MEDIUM',
    pattern: /^\s*Bearer\s+([A-Za-z0-9._~+/-]{20,}=*)\s*$/i,
    accept: (secret) => looksRandom(secret.replace(/^\s*Bearer\s+/i, '').trim()),
  },
];

function decodeBase64UrlJson(segment: string): any {
  try {
    return JSON.parse(Buffer.from(segment, 'base64url').toString('utf8'));
  } catch {
    return undefined;
  }
}

/** Structurally valid JWT that is not the well-known jwt.io sample token. */
function isRealisticJwt(token: string): boolean {
  const [header, payload] = token.split('.');
  const h = decodeBase64UrlJson(header);
  const p = decodeBase64UrlJson(payload);
  if (!h || typeof h !== 'object' || typeof h.alg !== 'string' || !p || typeof p !== 'object') return false;
  return !(p.sub === '1234567890' && p.name === 'John Doe');
}

/** Shannon entropy in bits per character. */
export function shannonEntropy(value: string): number {
  if (!value) return 0;
  const counts = new Map<string, number>();
  for (const ch of value) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / value.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function characterClasses(value: string): number {
  return [/[a-z]/, /[A-Z]/, /[0-9]/, /[^A-Za-z0-9]/].filter((r) => r.test(value)).length;
}

/** Long, high-entropy, mixed-class token without whitespace. */
function looksRandom(value: string): boolean {
  return value.length >= 16 && !/\s/.test(value) && shannonEntropy(value) >= 3.5 && characterClasses(value) >= 2;
}

export function isPlaceholderValue(value: string): boolean {
  const lower = value.toLowerCase();
  if (PLACEHOLDER_MARKERS.some((marker) => lower.includes(marker))) return true;
  // Low-variety strings: 'aaaaaaaaaaaaaaaa', '1234123412341234'
  return new Set(lower).size <= 4;
}

function normalizeName(name: string): string {
  return name.toLowerCase().replace(/[_-]/g, '');
}

export function isCredentialFieldName(name: string | undefined): boolean {
  if (!name) return false;
  const n = normalizeName(name);
  return CREDENTIAL_NAMES.has(n) || CREDENTIAL_SUFFIXES.some((suffix) => n.endsWith(suffix));
}

/** Classifies one example string. `fieldName` is the property/parameter/header the value belongs to. */
export function detectSecret(value: string, fieldName?: string): SecretMatch | undefined {
  if (value.length < 16 || isPlaceholderValue(value)) return undefined;

  for (const detector of DETECTORS) {
    const match = detector.pattern.exec(value);
    if (!match) continue;
    // A recognised format that fails its extra check (e.g. the jwt.io sample token) is not a
    // secret, and must not fall through to the generic name-based check either.
    if (detector.accept && !detector.accept(match[0].trim())) return undefined;
    const secret = (match[1] ?? match[0]).trim();
    return { kind: detector.kind, label: detector.label, severity: detector.severity, secret };
  }

  if (isCredentialFieldName(fieldName) && looksRandom(value)) {
    const lower = value.toLowerCase();
    if (!GENERIC_PLACEHOLDER_WORDS.some((word) => lower.includes(word))) {
      return { kind: 'generic-credential', label: `high-entropy '${fieldName}' value`, severity: 'MEDIUM', secret: value };
    }
  }
  return undefined;
}

/** Never print the secret: first 4 characters plus its length. */
export function maskSecret(secret: string): string {
  return `${secret.slice(0, 4)}… (${secret.length} chars)`;
}

interface Hit {
  segments: Array<string | number>;
  match: SecretMatch;
}

/** Field name an example keyword belongs to: parameter/header `name`, or the enclosing property key. */
function owningFieldName(node: any, parentKey: string | undefined, grandparentKey: string | undefined): string | undefined {
  if (typeof node?.name === 'string' && typeof node?.in === 'string') return node.name;
  if (grandparentKey === 'properties' || grandparentKey === 'headers') return parentKey;
  return undefined;
}

function scanSpec(raw: unknown): Hit[] {
  const hits: Hit[] = [];
  const visited = new Set<object>();

  const scanExample = (value: unknown, segments: Array<string | number>, fieldName: string | undefined): void => {
    if (typeof value === 'string') {
      const match = detectSecret(value, fieldName);
      if (match) hits.push({ segments, match });
      return;
    }
    if (!value || typeof value !== 'object' || visited.has(value)) return;
    visited.add(value);
    if (Array.isArray(value)) {
      value.forEach((item, i) => scanExample(item, [...segments, i], fieldName));
      return;
    }
    for (const [key, child] of Object.entries(value)) {
      if (key.startsWith('x-')) continue;
      // Credential-named keys inside the example name the value; other keys (Example Object `value`, example names...) inherit.
      scanExample(child, [...segments, key], isCredentialFieldName(key) ? key : fieldName);
    }
  };

  const walk = (node: unknown, segments: Array<string | number>, parentKey?: string, grandparentKey?: string): void => {
    if (!node || typeof node !== 'object' || visited.has(node)) return;
    visited.add(node);
    if (Array.isArray(node)) {
      // Array items (e.g. parameter objects) are not entries of a name map.
      node.forEach((item, i) => walk(item, [...segments, i], undefined, parentKey));
      return;
    }
    const parentIsNameMap = parentKey !== undefined && NAME_MAP_KEYS.has(parentKey);
    for (const [key, child] of Object.entries<any>(node)) {
      if (key.startsWith('x-')) continue;
      if (!parentIsNameMap && EXAMPLE_KEYWORDS.has(key)) {
        scanExample(child, [...segments, key], owningFieldName(node, parentKey, grandparentKey));
      } else {
        walk(child, [...segments, key], key, parentKey);
      }
    }
  };

  walk(raw, []);
  return hits;
}

export const secretsInExamplesRule: StaticRule = {
  id: 'ST-007',
  name: 'Secrets in Spec Examples',
  description:
    'Detects credential-looking values (private keys, cloud/SaaS tokens, JWTs, bearer tokens, high-entropy passwords) in example and default values of the specification',
  defaultSeverity: 'HIGH',
  owasp: ['API8:2023'],
  run(context: StaticContext): Finding[] {
    return scanSpec(context.spec.raw).map(({ segments, match }) => {
      const pointer = toJsonPointer(segments);
      const inPaths = segments[0] === 'paths' && typeof segments[1] === 'string';
      const methodSegment = typeof segments[2] === 'string' ? segments[2].toLowerCase() : undefined;
      const masked = maskSecret(match.secret);

      return {
        ruleId: 'ST-007',
        title: TITLE_SECRET_IN_EXAMPLE,
        severity: match.severity,
        category: 'static',
        path: inPaths ? String(segments[1]) : undefined,
        method: inPaths && methodSegment && HTTP_METHODS.has(methodSegment) ? methodSegment.toUpperCase() : undefined,
        message:
          `The example/default value at '${pointer}' looks like a ${match.label} (${masked}). API specifications are ` +
          'published to portals, SDKs and repositories, so a real credential here must be considered leaked.',
        remediation:
          'Revoke and rotate the credential if it was ever valid, then replace it with an obvious placeholder (e.g. "<your-api-key>") ' +
          'and keep real secrets out of the specification and its history.',
        details: { kind: match.kind, masked, specPointer: pointer },
      };
    });
  },
};
