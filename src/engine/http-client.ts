import { request as httpRequest } from 'node:http';
import { request as httpsRequest } from 'node:https';
import type {
  DynamicHttpClient,
  DynamicRequestConfig,
  DynamicResponse,
  RequestStats,
} from '../rules/types.js';

export const USER_AGENT = 'Guardrail-API-Security-Scanner/2.1';

/** Response bodies are truncated beyond this size to bound memory use. */
export const DEFAULT_MAX_RESPONSE_BYTES = 5 * 1024 * 1024;

/**
 * HTTP methods that must not change server state (RFC 9110 §9.2.1).
 * In safe mode (the default) dynamic probes are restricted to these.
 */
export const SAFE_METHODS: ReadonlySet<string> = new Set(['get', 'head', 'options']);

export function isSafeMethod(method: string): boolean {
  return SAFE_METHODS.has(method.toLowerCase());
}

/**
 * Header names that always carry credentials, regardless of what the spec declares.
 */
export const DEFAULT_CREDENTIAL_HEADERS: readonly string[] = [
  'authorization',
  'proxy-authorization',
  'cookie',
  'x-api-key',
];

/**
 * Collects the header names that carry credentials according to the spec's security
 * schemes (apiKey in header, apiKey in cookie => Cookie), merged with the defaults.
 */
export function collectCredentialHeaderNames(
  securitySchemes: Record<string, any> = {},
  extra: string[] = []
): string[] {
  const names = new Set<string>(DEFAULT_CREDENTIAL_HEADERS);

  for (const scheme of Object.values(securitySchemes)) {
    if (!scheme || typeof scheme !== 'object') continue;
    if (scheme.type === 'apiKey' && typeof scheme.name === 'string') {
      if (scheme.in === 'header') names.add(scheme.name.toLowerCase());
      if (scheme.in === 'cookie') names.add('cookie');
    }
  }

  for (const name of extra) {
    names.add(name.toLowerCase());
  }

  return [...names];
}

export class UnsafeMethodBlockedError extends Error {
  constructor(method: string, url: string) {
    super(
      `Blocked ${method.toUpperCase()} ${url}: state-changing methods are disabled in safe mode. ` +
        'Use --allow-destructive only against disposable environments.'
    );
    this.name = 'UnsafeMethodBlockedError';
  }
}

/**
 * The request never got an HTTP response (connection refused, DNS failure, reset...).
 * `code` is the underlying system error code when known (e.g. "ECONNREFUSED").
 */
export class HttpNetworkError extends Error {
  readonly code?: string;
  constructor(message: string, options: { code?: string; cause?: unknown } = {}) {
    super(message, { cause: options.cause });
    this.name = 'HttpNetworkError';
    this.code = options.code;
  }
}

/** The request (including reading the response body) exceeded its timeout. */
export class HttpTimeoutError extends HttpNetworkError {
  readonly timeout: number;
  constructor(timeout: number, cause?: unknown) {
    super(`timeout of ${timeout}ms exceeded`, { code: 'ETIMEDOUT', cause });
    this.name = 'HttpTimeoutError';
    this.timeout = timeout;
  }
}

/** Thrown only when a caller-supplied `validateStatus` rejects the status code. */
export class HttpStatusError extends Error {
  readonly response: DynamicResponse;
  constructor(response: DynamicResponse) {
    super(`Request failed with status code ${response.status}`);
    this.name = 'HttpStatusError';
    this.response = response;
  }
}

const TIMEOUT_CODES = new Set([
  'ETIMEDOUT',
  'ECONNABORTED',
  'UND_ERR_CONNECT_TIMEOUT',
  'UND_ERR_HEADERS_TIMEOUT',
  'UND_ERR_BODY_TIMEOUT',
]);

function errorName(err: unknown): string | undefined {
  return err && typeof err === 'object' && 'name' in err ? String((err as { name: unknown }).name) : undefined;
}

/** System error code of a fetch failure: fetch wraps it as `TypeError('fetch failed', { cause })`. */
function extractErrorCode(err: unknown): string | undefined {
  let current: any = err;
  for (let depth = 0; current && typeof current === 'object' && depth < 5; depth++) {
    if (typeof current.code === 'string') return current.code;
    // Happy-eyeballs connection attempts fail with an AggregateError of per-address errors
    if (Array.isArray(current.errors) && typeof current.errors[0]?.code === 'string') {
      return current.errors[0].code;
    }
    current = current.cause;
  }
  return undefined;
}

/** Raw rejection from global fetch caused by the network (not a programming error). */
function isRawFetchNetworkError(err: unknown): boolean {
  // Invalid URLs also reject with a TypeError carrying a cause, but with another message
  return err instanceof TypeError && err.message === 'fetch failed';
}

/** AbortSignal.timeout() rejects with a `TimeoutError` DOMException (`AbortError` on manual abort). */
function isRawTimeout(err: unknown): boolean {
  const name = errorName(err);
  return name === 'TimeoutError' || name === 'AbortError';
}

/**
 * True when the error means the request never got an HTTP response
 * (connection refused, DNS failure, reset, timeout...).
 */
export function isNetworkError(err: unknown): boolean {
  return err instanceof HttpNetworkError || isRawFetchNetworkError(err) || isRawTimeout(err);
}

export function isTimeoutError(err: unknown): boolean {
  if (err instanceof HttpTimeoutError || isRawTimeout(err)) return true;
  if (!isNetworkError(err)) return false;
  const code = extractErrorCode(err);
  return (code !== undefined && TIMEOUT_CODES.has(code)) || /timeout/i.test((err as Error).message);
}

/** Short description of a network error, e.g. "ECONNREFUSED" or "timeout of 5000ms exceeded". */
export function describeNetworkError(err: unknown): string {
  if (isNetworkError(err)) {
    if (isTimeoutError(err)) return (err as Error).message || 'timeout';
    return extractErrorCode(err) || (err as Error).message;
  }
  return err instanceof Error ? err.message : String(err);
}

export function createEmptyRequestStats(): RequestStats {
  return { sent: 0, responded: 0, networkErrors: 0, timeouts: 0, statusCodes: {} };
}

export interface CreateHttpClientOptions {
  baseUrl: string;
  timeout?: number;
  customHeaders?: Record<string, string>;
  /** Header names (case-insensitive) stripped from requests sent with `withoutCredentials`. */
  credentialHeaderNames?: string[];
  /** Allow POST/PUT/PATCH/DELETE probes. Defaults to false (safe mode). */
  allowDestructive?: boolean;
  /** Response bodies larger than this are truncated (`bodyTruncated: true`). Defaults to 5 MB. */
  maxResponseBytes?: number;
}

const ABSOLUTE_URL = /^[a-z][a-z\d+\-.]*:\/\//i;

function stringifyParam(value: unknown): string {
  if (value instanceof Date) return value.toISOString();
  if (typeof value === 'object') return JSON.stringify(value);
  return String(value);
}

/**
 * Joins `url` to `baseUrl` (unless `url` is absolute) and appends `params` as a query
 * string. Arrays become repeated keys (`a=1&a=2`); null/undefined values are skipped.
 */
export function buildRequestUrl(baseUrl: string, url: string, params?: Record<string, any>): string {
  let full = ABSOLUTE_URL.test(url) ? url : url ? `${baseUrl}/${url.replace(/^\/+/, '')}` : baseUrl;
  if (!params) return full;

  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    const values = Array.isArray(value) ? value : [value];
    for (const v of values) {
      if (v !== undefined && v !== null) search.append(key, stringifyParam(v));
    }
  }
  const query = search.toString();
  if (!query) return full;

  const hashIndex = full.indexOf('#');
  const hash = hashIndex >= 0 ? full.slice(hashIndex) : '';
  if (hashIndex >= 0) full = full.slice(0, hashIndex);
  return `${full}${full.includes('?') ? '&' : '?'}${query}${hash}`;
}

/** Strings and binary bodies are sent as-is; anything else is serialized as JSON. */
function encodeBody(data: unknown, headers: Headers): RequestInit['body'] {
  if (data === undefined || data === null) return undefined;
  if (
    typeof data === 'string' ||
    data instanceof URLSearchParams ||
    data instanceof ArrayBuffer ||
    ArrayBuffer.isView(data) ||
    data instanceof Blob
  ) {
    return data as RequestInit['body'];
  }
  if (!headers.has('content-type')) headers.set('content-type', 'application/json');
  return JSON.stringify(data);
}

/** Reads at most `maxBytes` of the body; the rest is discarded and the stream cancelled. */
async function readBodyCapped(
  response: Response,
  maxBytes: number
): Promise<{ text: string; truncated: boolean }> {
  if (!response.body) return { text: '', truncated: false };
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  let truncated = false;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    if (size + value.byteLength > maxBytes) {
      chunks.push(value.subarray(0, maxBytes - size));
      size = maxBytes;
      truncated = true;
      await reader.cancel().catch(() => undefined);
      break;
    }
    chunks.push(value);
    size += value.byteLength;
  }
  return { text: Buffer.concat(chunks, size).toString('utf8'), truncated };
}

/**
 * Lower-case header map. Repeated headers are joined with ', ' (fetch semantics);
 * `set-cookie` is joined the same way for convenience, and also returned unsplit
 * as `setCookies` because cookie values (Expires dates) may contain commas.
 */
function collectHeaders(response: Response): { headers: Record<string, string>; setCookies: string[] } {
  const headers: Record<string, string> = {};
  response.headers.forEach((value, name) => {
    if (name !== 'set-cookie') headers[name] = value;
  });
  const setCookies = response.headers.getSetCookie();
  if (setCookies.length > 0) headers['set-cookie'] = setCookies.join(', ');
  return { headers, setCookies };
}

/**
 * Methods the WHATWG fetch spec forbids (undici throws "method is unsupported"). A scanner
 * still needs TRACE/TRACK to detect Cross-Site Tracing, so they go through node:http.
 */
const FETCH_FORBIDDEN_METHODS = new Set(['TRACE', 'TRACK']);

interface RawResult {
  status: number;
  statusText: string;
  headers: Record<string, string>;
  setCookies: string[];
  text: string;
  truncated: boolean;
}

/** Minimal node:http(s) request with the same guarantees as the fetch path (timeout, size cap). */
function nodeHttpRequest(
  url: string,
  method: string,
  headers: Headers,
  timeoutMs: number,
  maxBytes: number
): Promise<RawResult> {
  return new Promise((resolve, reject) => {
    const target = new URL(url);
    const send = target.protocol === 'https:' ? httpsRequest : httpRequest;
    const outgoing: Record<string, string> = {};
    headers.forEach((value, name) => {
      outgoing[name] = value;
    });

    const req = send(target, { method, headers: outgoing }, (res) => {
      const chunks: Buffer[] = [];
      let size = 0;
      let truncated = false;
      res.on('data', (chunk: Buffer) => {
        if (truncated) return;
        if (size + chunk.length > maxBytes) {
          chunks.push(chunk.subarray(0, maxBytes - size));
          size = maxBytes;
          truncated = true;
          res.destroy();
          finish();
          return;
        }
        chunks.push(chunk);
        size += chunk.length;
      });
      res.on('end', finish);
      res.on('error', (err) => (truncated ? undefined : reject(err)));

      let done = false;
      function finish() {
        if (done) return;
        done = true;
        const collected: Record<string, string> = {};
        for (const [name, value] of Object.entries(res.headers)) {
          if (name === 'set-cookie' || value === undefined) continue;
          collected[name] = Array.isArray(value) ? value.join(', ') : value;
        }
        const setCookies = res.headers['set-cookie'] ?? [];
        if (setCookies.length > 0) collected['set-cookie'] = setCookies.join(', ');
        resolve({
          status: res.statusCode ?? 0,
          statusText: res.statusMessage ?? '',
          headers: collected,
          setCookies,
          text: Buffer.concat(chunks, size).toString('utf8'),
          truncated,
        });
      }
    });

    if (timeoutMs > 0) {
      req.setTimeout(timeoutMs, () => {
        const err = new Error(`timeout of ${timeoutMs}ms exceeded`) as Error & { code: string };
        err.code = 'ETIMEDOUT';
        req.destroy(err);
      });
    }
    req.on('error', reject);
    req.end();
  });
}

function parseBody(text: string, truncated: boolean, contentType: string | undefined): any {
  if (!text || truncated || !/\bjson\b/i.test(contentType ?? '')) return text;
  try {
    return JSON.parse(text);
  } catch {
    return text; // Malformed JSON: keep the raw text
  }
}

export function createHttpClient(options: CreateHttpClientOptions): DynamicHttpClient {
  const {
    baseUrl,
    timeout = 5000,
    customHeaders = {},
    credentialHeaderNames = DEFAULT_CREDENTIAL_HEADERS,
    allowDestructive = false,
    maxResponseBytes = DEFAULT_MAX_RESPONSE_BYTES,
  } = options;

  const normalizedBaseUrl = baseUrl.replace(/\/+$/, '');
  const credentialSet = new Set(credentialHeaderNames.map((h) => h.toLowerCase()));

  const stats = createEmptyRequestStats();
  const recordStatus = (status: number) => {
    stats.responded++;
    const key = String(status);
    stats.statusCodes[key] = (stats.statusCodes[key] ?? 0) + 1;
  };

  return {
    baseUrl: normalizedBaseUrl,
    allowDestructive,
    getStats(): RequestStats {
      return { ...stats, statusCodes: { ...stats.statusCodes } };
    },
    async request<T = any>(config: DynamicRequestConfig): Promise<DynamicResponse<T>> {
      const { withoutCredentials = false, validateStatus } = config;
      const method = config.method.toUpperCase();

      if (!allowDestructive && !isSafeMethod(method)) {
        throw new UnsafeMethodBlockedError(config.method, config.url);
      }

      // Custom headers are merged per request, never as shared defaults, so that
      // unauthenticated probes cannot inherit credentials.
      const headers = new Headers({ 'user-agent': USER_AGENT });
      for (const [key, value] of Object.entries(customHeaders)) {
        if (withoutCredentials && credentialSet.has(key.toLowerCase())) continue;
        headers.set(key, value);
      }
      for (const [key, value] of Object.entries(config.headers ?? {})) {
        if (value !== undefined && value !== null) headers.set(key, String(value));
      }

      const body = encodeBody(config.data, headers);
      if (body !== undefined && (method === 'GET' || method === 'HEAD')) {
        throw new Error(`Cannot send a request body with ${method} ${config.url}`);
      }

      const url = buildRequestUrl(normalizedBaseUrl, config.url, config.params);
      const requestTimeout = config.timeout ?? timeout;

      stats.sent++;
      let response: DynamicResponse<T>;

      if (FETCH_FORBIDDEN_METHODS.has(method)) {
        try {
          const raw = await nodeHttpRequest(url, method, headers, requestTimeout, maxResponseBytes);
          response = {
            status: raw.status,
            statusText: raw.statusText,
            headers: raw.headers,
            data: parseBody(raw.text, raw.truncated, raw.headers['content-type']),
            setCookies: raw.setCookies,
            bodyTruncated: raw.truncated,
          };
        } catch (err) {
          const code = extractErrorCode(err);
          stats.networkErrors++;
          if (code !== undefined && TIMEOUT_CODES.has(code)) {
            stats.timeouts++;
            throw new HttpTimeoutError(requestTimeout, err);
          }
          throw new HttpNetworkError(code ?? (err as Error).message, { code, cause: err });
        }
        recordStatus(response.status);
        if (validateStatus && !validateStatus(response.status)) throw new HttpStatusError(response);
        return response;
      }

      try {
        const res = await fetch(url, {
          method,
          headers,
          body,
          // A scanner must observe 3xx responses itself, not whatever they point to
          redirect: 'manual',
          signal: requestTimeout > 0 ? AbortSignal.timeout(requestTimeout) : undefined,
        });
        const { text, truncated } =
          method === 'HEAD' ? { text: '', truncated: false } : await readBodyCapped(res, maxResponseBytes);
        const { headers: responseHeaders, setCookies } = collectHeaders(res);

        response = {
          status: res.status,
          statusText: res.statusText,
          headers: responseHeaders,
          data: parseBody(text, truncated, responseHeaders['content-type']),
          setCookies,
          bodyTruncated: truncated,
        };
      } catch (err) {
        if (isRawTimeout(err)) {
          stats.networkErrors++;
          stats.timeouts++;
          throw new HttpTimeoutError(requestTimeout, err);
        }
        if (isRawFetchNetworkError(err)) {
          stats.networkErrors++;
          const code = extractErrorCode(err);
          if (code !== undefined && TIMEOUT_CODES.has(code)) {
            stats.timeouts++;
            throw new HttpTimeoutError(requestTimeout, err);
          }
          const cause = (err as Error).cause;
          const detail = code ?? (cause instanceof Error && cause.message ? cause.message : (err as Error).message);
          throw new HttpNetworkError(detail, { code, cause: err });
        }
        // Not a network failure (e.g. invalid URL or header): undo the count and rethrow
        stats.sent--;
        throw err;
      }

      recordStatus(response.status);
      if (validateStatus && !validateStatus(response.status)) {
        // The server still answered: recorded above, surfaced as a status error
        throw new HttpStatusError(response);
      }
      return response;
    },
  };
}

/**
 * Replaces OpenAPI path templates such as /pets/{id} with sample or fuzzed values.
 * Callers should pass values from `resolvePathParams` (see sample-values.ts); any
 * placeholder without a replacement falls back to '1'.
 */
export function buildEndpointUrl(
  pathTemplate: string,
  pathParamReplacements: Record<string, string> = {}
): string {
  return pathTemplate.replace(/\{([a-zA-Z0-9_.-]+)\}/g, (_, paramName) => {
    if (paramName in pathParamReplacements) {
      return encodeURIComponent(pathParamReplacements[paramName]);
    }
    // Default safe dummy value
    return '1';
  });
}
