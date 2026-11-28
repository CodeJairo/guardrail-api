import fs from 'node:fs';
import path from 'node:path';
import type { Severity } from '../rules/types.js';
import type { RuleSeverityOverride } from '../engine/severity-overrides.js';
import { ConfigValidationError, validateConfig } from './validate.js';

export interface GuardrailConfig {
  failOn?: Severity;
  targetUrl?: string;
  timeout?: number;
  customHeaders?: Record<string, string>;
  /** Allow POST/PUT/PATCH/DELETE dynamic probes. Only use against disposable environments. */
  allowDestructive?: boolean;
  /** Extra header names that carry credentials (stripped from unauthenticated probes). */
  credentialHeaders?: string[];
  /** Path to a baseline file (relative to the working directory). */
  baseline?: string;
  /**
   * Values for path parameters used by dynamic probes, keyed by parameter name
   * (e.g. `{ "userId": "42" }`). Take precedence over spec examples and defaults.
   */
  pathParams?: Record<string, string>;
  /**
   * Credential headers of a second identity (identity B), e.g.
   * `{ "Authorization": "Bearer <token of another user>" }`. Enables the BOLA probe (DY-005).
   */
  secondaryHeaders?: Record<string, string>;
  ignore?: {
    /** Exact paths or globs (`/admin/**`, `/v1/*\/health`), optionally method-prefixed (`DELETE /users/*`). */
    endpoints?: string[];
    rules?: string[];
  };
  /**
   * Per-rule severity overrides, e.g. { "ST-002": "off", "DY-002": "LOW" }.
   * Values are case-insensitive; 'off' drops all findings of that rule.
   */
  rules?: Record<string, RuleSeverityOverride>;
}

export const DEFAULT_CONFIG_FILENAMES = ['.guardrailrc.json', '.guardrailrc'];

export function loadConfig(explicitPath?: string): GuardrailConfig | null {
  let configPath: string | null = null;

  if (explicitPath) {
    const resolved = path.isAbsolute(explicitPath)
      ? explicitPath
      : path.resolve(process.cwd(), explicitPath);

    if (!fs.existsSync(resolved)) {
      throw new Error(`Configuration file not found at: ${resolved}`);
    }
    configPath = resolved;
  } else {
    for (const filename of DEFAULT_CONFIG_FILENAMES) {
      const candidate = path.resolve(process.cwd(), filename);
      if (fs.existsSync(candidate)) {
        configPath = candidate;
        break;
      }
    }
  }

  if (!configPath) {
    return null;
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(fs.readFileSync(configPath, 'utf-8'));
  } catch (err: any) {
    throw new Error(`Failed to parse configuration file (${configPath}): ${err.message || err}`);
  }

  return validateConfig(parsed, configPath);
}

export { ConfigValidationError, validateConfig };
