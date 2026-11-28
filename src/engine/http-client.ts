import axios, { type AxiosInstance, type AxiosResponse } from 'axios';
import type { DynamicHttpClient, DynamicRequestConfig, RequestStats } from '../rules/types.js';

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
 * True when the error means the request never got an HTTP response
 * (connection refused, DNS failure, reset, timeout...).
 */
export function isNetworkError(err: unknown): boolean {
  return axios.isAxiosError(err) && !err.response;
}

export function isTimeoutError(err: unknown): boolean {
  if (!axios.isAxiosError(err)) return false;
  return err.code === 'ECONNABORTED' || err.code === 'ETIMEDOUT' || /timeout/i.test(err.message);
}

/** Short description of a network error, e.g. "ECONNREFUSED" or "timeout of 5000ms exceeded". */
export function describeNetworkError(err: unknown): string {
  if (axios.isAxiosError(err)) {
    if (isTimeoutError(err)) return err.message || 'timeout';
    return err.code || err.message;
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
}

export function createHttpClient(options: CreateHttpClientOptions): DynamicHttpClient {
  const {
    baseUrl,
    timeout = 5000,
    customHeaders = {},
    credentialHeaderNames = DEFAULT_CREDENTIAL_HEADERS,
    allowDestructive = false,
  } = options;

  const normalizedBaseUrl = baseUrl.replace(/\/+$/, '');
  const credentialSet = new Set(credentialHeaderNames.map((h) => h.toLowerCase()));

  // Custom headers are deliberately NOT set as instance defaults: axios merges defaults
  // into every request, which would leak credentials into unauthenticated probes.
  const instance: AxiosInstance = axios.create({
    baseURL: normalizedBaseUrl,
    timeout,
    headers: {
      'User-Agent': 'Guardrail-API-Security-Scanner/1.0',
    },
    validateStatus: () => true, // capture all status codes (including 4xx and 5xx)
  });

  const stats = createEmptyRequestStats();
  const recordStatus = (status: number) => {
    stats.responded++;
    const key = String(status);
    stats.statusCodes[key] = (stats.statusCodes[key] ?? 0) + 1;
  };

  return {
    axios: instance,
    baseUrl: normalizedBaseUrl,
    allowDestructive,
    getStats(): RequestStats {
      return { ...stats, statusCodes: { ...stats.statusCodes } };
    },
    async request<T = any>(config: DynamicRequestConfig): Promise<AxiosResponse<T>> {
      const { withoutCredentials = false, ...axiosConfig } = config;

      if (!allowDestructive && !isSafeMethod(axiosConfig.method)) {
        throw new UnsafeMethodBlockedError(axiosConfig.method, axiosConfig.url);
      }

      const baseHeaders = withoutCredentials
        ? Object.fromEntries(
            Object.entries(customHeaders).filter(([key]) => !credentialSet.has(key.toLowerCase()))
          )
        : customHeaders;

      stats.sent++;
      try {
        const response = await instance.request<T>({
          ...axiosConfig,
          headers: {
            ...baseHeaders,
            ...axiosConfig.headers,
          },
        });
        recordStatus(response.status);
        return response;
      } catch (err) {
        if (axios.isAxiosError(err) && err.response) {
          // A caller-supplied validateStatus rejected the response: it still answered.
          recordStatus(err.response.status);
        } else {
          stats.networkErrors++;
          if (isTimeoutError(err)) stats.timeouts++;
        }
        throw err;
      }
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
