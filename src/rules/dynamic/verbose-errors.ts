import { buildEndpointUrl, isNetworkError } from '../../engine/http-client.js';
import { resolvePathParams } from '../../engine/sample-values.js';
import type { DynamicContext, DynamicRequestConfig, DynamicRule, Finding, Severity } from '../types.js';
import { fullUrl, headerValue, truncate, UNKNOWN_ROUTE, withQuery, type ProbeResponse } from './helpers.js';

const RULE_ID = 'DY-007';

/** Breaks typed parameters and naive SQL/template string building. */
const MALFORMED_VALUE = `guardrail'"<>;--`;
/** Truncated JSON document, sent only in destructive mode. */
const MALFORMED_JSON = '{"guardrail": ';

export type DisclosureKind = 'sql-error' | 'debug-page' | 'stack-trace' | 'file-path';

const KIND_SEVERITY: Record<DisclosureKind, Severity> = {
  'sql-error': 'HIGH',
  'debug-page': 'HIGH',
  'stack-trace': 'MEDIUM',
  'file-path': 'LOW',
};

const KIND_LABEL: Record<DisclosureKind, string> = {
  'sql-error': 'database error message',
  'debug-page': 'framework debug page',
  'stack-trace': 'stack trace',
  'file-path': 'internal file path',
};

interface Pattern {
  kind: DisclosureKind;
  tech: string;
  regex: RegExp;
}

const PATTERNS: Pattern[] = [
  // SQL / database errors
  { kind: 'sql-error', tech: 'MySQL', regex: /You have an error in your SQL syntax|\bER_PARSE_ERROR\b|com\.mysql\.jdbc|MySqlException/i },
  { kind: 'sql-error', tech: 'PostgreSQL', regex: /\bPG::\w+Error|PSQLException|org\.postgresql\.|syntax error at or near "|unterminated quoted string at or near/ },
  { kind: 'sql-error', tech: 'Oracle', regex: /\bORA-\d{5}\b/ },
  { kind: 'sql-error', tech: 'SQL Server', regex: /Unclosed quotation mark after the character string|Incorrect syntax near|System\.Data\.SqlClient|Microsoft OLE DB Provider for SQL Server|ODBC SQL Server Driver/i },
  { kind: 'sql-error', tech: 'SQLite', regex: /SQLITE_ERROR|sqlite3\.OperationalError|SQLiteException|near "[^"]{0,40}": syntax error/ },
  { kind: 'sql-error', tech: 'SQL', regex: /SQLSTATE\[\w+\]|SequelizeDatabaseError|QueryFailedError|PrismaClient\w*Error/ },
  // Framework debug pages
  { kind: 'debug-page', tech: 'Django', regex: /seeing this error because you have\s*(?:<code>)?\s*DEBUG = True/i },
  { kind: 'debug-page', tech: 'Werkzeug/Flask', regex: /Werkzeug Debugger|werkzeug\.debug/i },
  { kind: 'debug-page', tech: 'Laravel', regex: /Whoops! There was an error|Whoops\\Exception|Illuminate\\[\w\\]+Exception/ },
  { kind: 'debug-page', tech: 'Symfony', regex: /Symfony\\Component\\[\w\\]+Exception|sf-dump/ },
  { kind: 'debug-page', tech: 'ASP.NET', regex: /Server Error in '\/[^']*' Application/ },
  { kind: 'debug-page', tech: 'Rails', regex: /Action Controller: Exception caught|better_errors/ },
  { kind: 'debug-page', tech: 'Express', regex: /<pre>[^<]*Error[^<]*<br>\s*(?:&nbsp;\s*)+at / },
  // Stack traces
  { kind: 'stack-trace', tech: 'Java', regex: /\bat [\w$]+(?:\.[\w$<>]+)+\([\w$]+\.java:\d+\)|\b(?:java|javax|jakarta)\.[\w.]+(?:Exception|Error)\b/ },
  { kind: 'stack-trace', tech: '.NET', regex: /\bat [\w.`<>[\]]+\([^)]*\) in [^\n]+:line \d+|\bSystem\.[\w.]*Exception\b/ },
  { kind: 'stack-trace', tech: 'Python', regex: /Traceback \(most recent call last\)|File "[^"]+\.py", line \d+/ },
  { kind: 'stack-trace', tech: 'Node.js', regex: /\bat (?:[\w$.<>[\] ]+ \()?(?:file:\/\/)?(?:\/|[A-Za-z]:\\)[^\s()]+\.(?:js|mjs|cjs|ts):\d+:\d+|node:internal\/[\w/]+:\d+/ },
  { kind: 'stack-trace', tech: 'Go', regex: /goroutine \d+ \[[\w ]+\]:|\S+\.go:\d+ \+0x[0-9a-f]+/ },
  { kind: 'stack-trace', tech: 'PHP', regex: /(?:Fatal error|Parse error|Uncaught [\w\\]+)[^\n]{0,200}?\.php(?::\d+| on line \d+)|Stack trace:\s*#0 / },
  { kind: 'stack-trace', tech: 'Ruby', regex: /\S+\.rb:\d+:in [`']/ },
  // Internal file paths
  { kind: 'file-path', tech: 'Unix path', regex: /(?:^|[\s"'(=:])\/(?:home|var|usr|srv|opt|app|root|Users|workspace)\/[\w.@-]+(?:\/[\w.@-]+)+/ },
  { kind: 'file-path', tech: 'Windows path', regex: /\b[A-Z]:\\(?:[\w .-]+\\)+[\w .-]+\.\w{1,5}\b/ },
];

/** JSON property names that carry a stack trace when present in an error body. */
const STACK_KEYS = /^(stack|stackTrace|stack_trace|backtrace|exception|trace)$/i;
/** Response headers that only debug/profiler modes send. */
const DEBUG_HEADERS = ['x-debug-token', 'x-debug-token-link', 'x-debug-exception'];

export interface DisclosureEvidence {
  kind: DisclosureKind;
  tech: string;
  /** Short, truncated excerpt around the match. */
  excerpt: string;
}

/** All string leaves of a JSON body (keys with stack traces are reported as such). */
function collectStrings(value: unknown, out: string[], stackKeys: string[], depth = 0): void {
  if (depth > 10) return;
  if (typeof value === 'string') out.push(value);
  else if (Array.isArray(value)) value.forEach((v) => collectStrings(v, out, stackKeys, depth + 1));
  else if (value && typeof value === 'object') {
    for (const [key, child] of Object.entries(value)) {
      const nonEmpty = typeof child === 'string' ? child.trim() !== '' : Array.isArray(child) && child.length > 0;
      if (STACK_KEYS.test(key) && nonEmpty) stackKeys.push(key);
      collectStrings(child, out, stackKeys, depth + 1);
    }
  }
}

/** Finds technical details leaked by an error response (at most one evidence per technology). */
export function detectDisclosure(res: Pick<ProbeResponse, 'data' | 'headers'>): DisclosureEvidence[] {
  const strings: string[] = [];
  const stackKeys: string[] = [];
  collectStrings(res.data, strings, stackKeys);
  const text = strings.join('\n');

  const evidence: DisclosureEvidence[] = [];
  const seen = new Set<string>();
  for (const pattern of PATTERNS) {
    const match = pattern.regex.exec(text);
    if (!match || seen.has(pattern.tech)) continue;
    seen.add(pattern.tech);
    const start = Math.max(0, match.index - 40);
    evidence.push({
      kind: pattern.kind,
      tech: pattern.tech,
      excerpt: truncate(text.slice(start, match.index + match[0].length + 40)),
    });
  }
  if (stackKeys.length > 0 && !evidence.some((e) => e.kind === 'stack-trace')) {
    evidence.push({ kind: 'stack-trace', tech: 'JSON', excerpt: `error body exposes property '${stackKeys[0]}'` });
  }
  for (const header of DEBUG_HEADERS) {
    const value = headerValue(res as ProbeResponse, header);
    if (value !== undefined) {
      evidence.push({ kind: 'debug-page', tech: 'debug header', excerpt: `${header}: ${truncate(value, 60)}` });
      break;
    }
  }
  return evidence;
}

interface Probe {
  config: DynamicRequestConfig;
  /** Human-readable description of what was malformed. */
  label: string;
}

function highestSeverity(kinds: DisclosureKind[]): Severity {
  const order: Severity[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];
  return order.find((s) => kinds.some((k) => KIND_SEVERITY[k] === s)) ?? 'LOW';
}

export const verboseErrorsRule: DynamicRule = {
  id: RULE_ID,
  name: 'Verbose Error Disclosure',
  description:
    'Provokes error responses with malformed input and reports stack traces, database errors, framework debug pages and internal file paths in them',
  defaultSeverity: 'MEDIUM',
  owasp: ['API8:2023'],
  async run(context: DynamicContext): Promise<Finding[]> {
    const findings: Finding[] = [];
    const { spec, client } = context;

    const targets: Array<{ method?: string; path?: string; probes: Probe[] }> = [];

    for (const op of spec.operations) {
      const probes: Probe[] = [];
      const samples = resolvePathParams(op, context.pathParams);
      const sampleUrl = buildEndpointUrl(op.path, samples);
      const pathNames = Object.keys(samples);
      const queryNames = op.parameters.filter((p) => p.in === 'query').map((p) => p.name);

      if (op.method === 'get') {
        if (pathNames.length > 0) {
          const malformed = Object.fromEntries(pathNames.map((n) => [n, MALFORMED_VALUE]));
          probes.push({
            config: { method: 'get', url: buildEndpointUrl(op.path, malformed) },
            label: `path parameter(s) ${pathNames.join(', ')} = ${MALFORMED_VALUE}`,
          });
        }
        if (queryNames.length > 0) {
          probes.push({
            config: {
              method: 'get',
              url: sampleUrl,
              params: Object.fromEntries(queryNames.map((n) => [n, MALFORMED_VALUE])),
            },
            label: `query parameter(s) ${queryNames.join(', ')} = ${MALFORMED_VALUE}`,
          });
        }
      } else if (client.allowDestructive && ['post', 'put', 'patch'].includes(op.method) && op.requestBody) {
        // State-changing: only with --allow-destructive. A truncated JSON body should be
        // rejected by the parser before any handler runs.
        probes.push({
          config: {
            method: op.method,
            url: sampleUrl,
            headers: { 'Content-Type': 'application/json' },
            data: MALFORMED_JSON,
          },
          label: 'truncated JSON request body',
        });
      }
      if (probes.length > 0) targets.push({ method: op.method.toUpperCase(), path: op.path, probes });
    }

    // Unknown route: default 404 handlers in debug mode list routes or dump stack traces
    const unknownRoute = `${UNKNOWN_ROUTE}/${encodeURIComponent(MALFORMED_VALUE)}`;
    targets.push({ probes: [{ config: { method: 'get', url: unknownRoute }, label: 'unknown route' }] });

    for (const target of targets) {
      const evidence: Array<DisclosureEvidence & { statusCode: number; probe: string }> = [];
      let reproduction: string | undefined;

      for (const probe of target.probes) {
        let res: ProbeResponse;
        try {
          res = await client.request(probe.config);
        } catch (err) {
          // Network dropouts are tracked in the client request stats
          if (!isNetworkError(err)) throw err;
          continue;
        }
        if (res.status < 400) continue;
        const found = detectDisclosure(res);
        if (found.length === 0) continue;
        evidence.push(...found.map((e) => ({ ...e, statusCode: res.status, probe: probe.label })));
        if (!reproduction && probe.config.method === 'get') {
          const url = withQuery(probe.config.url, probe.config.params as Record<string, string> | undefined);
          reproduction = `curl -i -X GET "${fullUrl(context.targetUrl, url)}"`;
        }
      }
      if (evidence.length === 0) continue;

      const kinds = [...new Set(evidence.map((e) => e.kind))];
      const where = target.path ? `${target.method} ${target.path}` : `An unknown route (GET ${unknownRoute})`;
      findings.push({
        ruleId: RULE_ID,
        title: 'Verbose Error Disclosure',
        severity: highestSeverity(kinds),
        category: 'dynamic',
        ...(target.path && { path: target.path, method: target.method }),
        message:
          `${where} answered malformed input with an error response that discloses ` +
          `${kinds.map((k) => KIND_LABEL[k]).join(', ')} (${[...new Set(evidence.map((e) => e.tech))].join(', ')}).`,
        remediation:
          'Return generic error bodies (e.g. RFC 9457 problem details without internals), log stack traces and ' +
          'database errors server-side only, and disable debug mode / developer error pages in deployed environments.',
        ...(reproduction && { reproduction }),
        details: {
          ...(!target.path && { probeUrl: unknownRoute }),
          evidence: evidence.slice(0, 5).map(({ kind, tech, excerpt, statusCode, probe }) => ({
            kind,
            tech,
            statusCode,
            probe,
            excerpt,
          })),
        },
      });
    }

    return findings;
  },
};
