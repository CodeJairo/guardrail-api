/**
 * Small helpers shared by the dynamic rules. They only rely on the documented
 * response contract of `DynamicHttpClient.request`: `status`, lower-case
 * `headers[name]` and `data` (parsed JSON for JSON bodies, otherwise a string).
 */

export interface ProbeResponse {
  status: number;
  // Header map keyed by lower-case name (typed loosely to stay client-agnostic)
  headers: any;
  data: unknown;
}

/** Absolute URL for a reproduction command. */
export function fullUrl(targetUrl: string, relativeUrl: string): string {
  return `${targetUrl.replace(/\/+$/, '')}${relativeUrl}`;
}

/** Appends a query string built from `params` to a relative URL. */
export function withQuery(url: string, params?: Record<string, string>): string {
  if (!params || Object.keys(params).length === 0) return url;
  return `${url}${url.includes('?') ? '&' : '?'}${new URLSearchParams(params).toString()}`;
}

/** Reads a response header as a string (headers are keyed in lower case). */
export function headerValue(res: ProbeResponse, name: string): string | undefined {
  const value = res.headers?.[name.toLowerCase()];
  if (value === undefined || value === null) return undefined;
  return Array.isArray(value) ? value.join(', ') : String(value);
}

export function isSuccess(status: number): boolean {
  return status >= 200 && status < 300;
}

/** True when the body was parsed as JSON (object or array). */
export function hasJsonBody(res: ProbeResponse): boolean {
  if (res.data === null || typeof res.data !== 'object') return false;
  const contentType = headerValue(res, 'content-type');
  return !contentType || /json/i.test(contentType);
}

/** Response body as text, whatever form the client returned it in. */
export function bodyAsText(data: unknown): string {
  if (data === undefined || data === null) return '';
  if (typeof data === 'string') return data;
  try {
    return JSON.stringify(data);
  } catch {
    return String(data);
  }
}

/** Shortens long text for finding details, keeping both ends. */
export function truncate(text: string, max = 160): string {
  const flat = text.replace(/\s+/g, ' ').trim();
  if (flat.length <= max) return flat;
  return `${flat.slice(0, max - 1)}…`;
}

/** A route no real API serves; used to detect catch-all handlers and default error pages. */
export const UNKNOWN_ROUTE = '/guardrail-probe-nonexistent-route';

const REDACTED = '<redacted>';

/**
 * Masks a credential header value for reproduction commands: keeps the auth
 * scheme (`Bearer`, `Basic`...) and cookie names, never the secret itself.
 */
export function maskHeaderValue(name: string, value: string): string {
  if (name.toLowerCase() === 'cookie') {
    return value
      .split(';')
      .map((pair) => pair.trim())
      .filter(Boolean)
      .map((pair) => {
        const eq = pair.indexOf('=');
        return eq > 0 ? `${pair.slice(0, eq)}=${REDACTED}` : REDACTED;
      })
      .join('; ');
  }
  const scheme = /^([A-Za-z][A-Za-z0-9_-]*)\s+\S/.exec(value);
  return scheme ? `${scheme[1]} ${REDACTED}` : REDACTED;
}
