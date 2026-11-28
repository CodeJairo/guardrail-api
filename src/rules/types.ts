import type { OpenAPIV2, OpenAPIV3, OpenAPIV3_1 } from 'openapi-types';

export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';

export const SEVERITY_LEVELS: Record<Severity, number> = {
  CRITICAL: 5,
  HIGH: 4,
  MEDIUM: 3,
  LOW: 2,
  INFO: 1,
};

/** 1-based position of a finding inside the local spec file. */
export interface SourceLocation {
  line: number;
  column: number;
}

export interface Finding {
  ruleId: string;
  title: string;
  severity: Severity;
  category: 'static' | 'dynamic';
  path?: string;
  method?: string;
  message: string;
  remediation: string;
  reproduction?: string;
  details?: Record<string, unknown>;
  /** Populated by the runner for local spec files (absent for remote URL specs). */
  location?: SourceLocation;
  /** OWASP API Security Top 10 (2023) categories of the rule, e.g. `['API2:2023']`. Populated by the runner. */
  owasp?: OwaspApiCategory[];
}

export type AnyOpenAPISpec =
  | OpenAPIV2.Document
  | OpenAPIV3.Document
  | OpenAPIV3_1.Document;

export interface NormalizedSecurityRequirement {
  name: string;
  scopes: string[];
}

export interface NormalizedParameter {
  name: string;
  in: 'query' | 'header' | 'path' | 'cookie' | 'formData' | 'body';
  required?: boolean;
  type?: string;
  schema?: any;
  description?: string;
  /** Parameter-level `example` (OpenAPI 3.x, or `x-example` in Swagger 2.0). */
  example?: unknown;
  /** Parameter-level `examples` map of Example Objects (OpenAPI 3.x). */
  examples?: Record<string, unknown>;
}

export interface NormalizedOperation {
  path: string;
  method: 'get' | 'post' | 'put' | 'delete' | 'patch' | 'options' | 'head';
  operationId?: string;
  summary?: string;
  description?: string;
  security?: NormalizedSecurityRequirement[];
  parameters: NormalizedParameter[];
  requestBody?: {
    required?: boolean;
    schema?: any;
    contentType?: string;
  };
  responses?: Record<string, any>;
  rawOperation: any;
}

export interface NormalizedApiSpec {
  raw: AnyOpenAPISpec;
  dereferenced: AnyOpenAPISpec;
  version: '2.0' | '3.0' | '3.1';
  title: string;
  description?: string;
  servers: string[];
  globalSecurity: NormalizedSecurityRequirement[];
  securitySchemes: Record<string, any>;
  operations: NormalizedOperation[];
}

export interface StaticContext {
  spec: NormalizedApiSpec;
  specPath: string;
}

export interface DynamicRequestConfig {
  method: string;
  url: string;
  headers?: Record<string, string>;
  /** Appended as a query string; arrays become repeated keys, null/undefined are skipped. */
  params?: Record<string, any>;
  /** Request body: strings/binary are sent as-is, anything else as JSON. */
  data?: any;
  /** Optional: reject with `HttpStatusError` when this returns false. By default no status rejects. */
  validateStatus?: (status: number) => boolean;
  /** Per-request timeout in ms (overrides the client default). */
  timeout?: number;
  /** Strip credential headers (Authorization, Cookie, apiKey headers...) from this request. */
  withoutCredentials?: boolean;
}

/** Request statistics collected by the HTTP client for every probe it sends. */
export interface RequestStats {
  /** Requests actually sent over the network (safe-mode blocked requests are not counted). */
  sent: number;
  /** Requests that received an HTTP response (any status code). */
  responded: number;
  /** Requests that failed without an HTTP response (connection refused, DNS, timeout...). */
  networkErrors: number;
  /** Subset of `networkErrors` caused by timeouts. */
  timeouts: number;
  /** Histogram of response status codes, keyed by code (e.g. `{ "200": 3, "404": 1 }`). */
  statusCodes: Record<string, number>;
}

/** HTTP response returned by `DynamicHttpClient.request` (any status code, 3xx included). */
export interface DynamicResponse<T = any> {
  status: number;
  statusText: string;
  /** Response headers keyed by lower-case name; repeated headers are joined with ', '. */
  headers: Record<string, string>;
  /** Parsed JSON when the content-type is JSON and parsing succeeds, otherwise the body text. */
  data: T;
  /** Every `Set-Cookie` header value, unjoined (cookie values may contain commas). */
  setCookies: string[];
  /** True when the body exceeded the client's size limit and was cut (then `data` is raw text). */
  bodyTruncated: boolean;
}

export interface DynamicHttpClient {
  baseUrl: string;
  /** Whether state-changing methods (POST/PUT/PATCH/DELETE) may be sent. */
  allowDestructive: boolean;
  /**
   * Sends a request relative to `baseUrl`. Resolves for every HTTP status (redirects are
   * not followed); rejects on network errors/timeouts (see `isNetworkError`).
   */
  request<T = any>(config: DynamicRequestConfig): Promise<DynamicResponse<T>>;
  /** Returns a snapshot of the request statistics collected so far. */
  getStats(): RequestStats;
}

/** An operation a dynamic rule could not reach a verdict on. */
export interface InconclusiveOperation {
  ruleId: string;
  method: string;
  path: string;
  /** Human-readable reason, e.g. "HTTP 404" or "network error: ECONNREFUSED". */
  reason: string;
  statusCode?: number;
}

/** A dynamic rule that did not run at all, e.g. because required configuration is missing. */
export interface SkippedRule {
  ruleId: string;
  reason: string;
  /** How to enable the rule, e.g. "set --auth-b to test BOLA". */
  hint?: string;
}

export interface DynamicContext {
  spec: NormalizedApiSpec;
  targetUrl: string;
  client: DynamicHttpClient;
  customHeaders?: Record<string, string>;
  timeout?: number;
  /** User-supplied path parameter values (config `pathParams`), keyed by parameter name. */
  pathParams?: Record<string, string>;
  /** Records an operation whose probe result was inconclusive (not a pass). */
  reportInconclusive?: (entry: InconclusiveOperation) => void;
  /**
   * Headers of a second identity (config `secondaryHeaders` / `--auth-b`). They replace
   * the primary credential headers on requests made "as identity B" (DY-005).
   */
  secondaryHeaders?: Record<string, string>;
  /** Records that a rule was skipped entirely (not a pass). */
  reportRuleSkipped?: (entry: SkippedRule) => void;
}

/** OWASP API Security Top 10 – 2023 (https://owasp.org/API-Security/editions/2023/en/0x11-t10/). */
export const OWASP_API_TOP10_2023 = {
  'API1:2023': 'Broken Object Level Authorization',
  'API2:2023': 'Broken Authentication',
  'API3:2023': 'Broken Object Property Level Authorization',
  'API4:2023': 'Unrestricted Resource Consumption',
  'API5:2023': 'Broken Function Level Authorization',
  'API6:2023': 'Unrestricted Access to Sensitive Business Flows',
  'API7:2023': 'Server Side Request Forgery',
  'API8:2023': 'Security Misconfiguration',
  'API9:2023': 'Improper Inventory Management',
  'API10:2023': 'Unsafe Consumption of APIs',
} as const;

export type OwaspApiCategory = keyof typeof OWASP_API_TOP10_2023;

export interface StaticRule {
  id: string;
  name: string;
  description: string;
  defaultSeverity: Severity;
  /** OWASP API Security Top 10 (2023) categories this rule covers, e.g. ['API2:2023']. */
  owasp: readonly OwaspApiCategory[];
  run(context: StaticContext): Promise<Finding[]> | Finding[];
}

export interface DynamicRule {
  id: string;
  name: string;
  description: string;
  defaultSeverity: Severity;
  /** OWASP API Security Top 10 (2023) categories this rule covers, e.g. ['API2:2023']. */
  owasp: readonly OwaspApiCategory[];
  run(context: DynamicContext): Promise<Finding[]> | Finding[];
}
