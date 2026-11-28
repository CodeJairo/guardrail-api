import type { AxiosInstance, AxiosResponse } from 'axios';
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
  params?: Record<string, any>;
  data?: any;
  validateStatus?: (status: number) => boolean;
  timeout?: number;
  /** Strip credential headers (Authorization, Cookie, apiKey headers...) from this request. */
  withoutCredentials?: boolean;
}

export interface DynamicHttpClient {
  axios: AxiosInstance;
  baseUrl: string;
  /** Whether state-changing methods (POST/PUT/PATCH/DELETE) may be sent. */
  allowDestructive: boolean;
  request<T = any>(config: DynamicRequestConfig): Promise<AxiosResponse<T>>;
}

export interface DynamicContext {
  spec: NormalizedApiSpec;
  targetUrl: string;
  client: DynamicHttpClient;
  customHeaders?: Record<string, string>;
  timeout?: number;
}

export interface StaticRule {
  id: string;
  name: string;
  description: string;
  defaultSeverity: Severity;
  run(context: StaticContext): Promise<Finding[]> | Finding[];
}

export interface DynamicRule {
  id: string;
  name: string;
  description: string;
  defaultSeverity: Severity;
  run(context: DynamicContext): Promise<Finding[]> | Finding[];
}
