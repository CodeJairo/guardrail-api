import type { Finding, Severity, StaticContext, StaticRule } from '../types.js';

/** Path segments that indicate privileged or secret-handling resources (CRITICAL when public). */
const CRITICAL_KEYWORDS = [
  'admin',
  'role',
  'roles',
  'permission',
  'permissions',
  'billing',
  'payment',
  'payments',
  'internal',
  'key',
  'keys',
  'token',
  'tokens',
  'secret',
  'secrets',
  'credential',
  'credentials',
  'pass',
  'password',
  'config',
];

/**
 * Generic resource names that are often public by design (public profiles, signup,
 * feature settings). Still worth reviewing, but reported as HIGH instead of CRITICAL.
 */
const HIGH_KEYWORDS = ['user', 'users', 'account', 'accounts', 'setting', 'settings'];

/**
 * Authentication bootstrap endpoints must be reachable without credentials (you cannot
 * require a token to obtain a token), so keyword matches like 'token' or 'password'
 * on these paths are false positives.
 */
const AUTH_FLOW_SEGMENTS = new Set([
  'login',
  'logout',
  'signin',
  'sign-in',
  'signup',
  'sign-up',
  'register',
  'oauth',
  'oauth2',
  'token',
  'refresh',
  'forgot-password',
  'reset-password',
  'password-reset',
  '.well-known',
]);

function matchKeyword(pathLower: string, keywords: string[]): string | undefined {
  return keywords.find((keyword) => {
    const regex = new RegExp(`(^|[/_\\-])${keyword}([/_\\-]|$)`, 'i');
    return regex.test(pathLower);
  });
}

/** True for authentication bootstrap paths (login, signup, token…), which must be public. */
export function isAuthFlowPath(pathLower: string): boolean {
  return pathLower.split('/').some((segment) => AUTH_FLOW_SEGMENTS.has(segment));
}

export const unprotectedEndpointsRule: StaticRule = {
  id: 'ST-003',
  name: 'Unprotected Sensitive or Destructive Endpoints',
  description: 'Identifies sensitive or administrative endpoints exposed without authentication or role restrictions',
  defaultSeverity: 'CRITICAL',
  owasp: ['API2:2023', 'API5:2023'],
  run(context: StaticContext): Finding[] {
    const findings: Finding[] = [];
    const { spec } = context;

    for (const op of spec.operations) {
      const isSecured = Boolean(op.security && op.security.length > 0);
      const method = op.method.toUpperCase();
      const pathLower = op.path.toLowerCase();

      if (isSecured || method === 'OPTIONS') continue;

      let matchedKeyword: string | undefined;
      let severity: Severity = 'CRITICAL';
      if (!isAuthFlowPath(pathLower)) {
        matchedKeyword = matchKeyword(pathLower, CRITICAL_KEYWORDS);
        if (!matchedKeyword) {
          matchedKeyword = matchKeyword(pathLower, HIGH_KEYWORDS);
          severity = 'HIGH';
        }
      }

      if (matchedKeyword) {
        findings.push({
          ruleId: 'ST-003',
          title: 'Sensitive Endpoint Exposed Without Security Constraints',
          severity,
          category: 'static',
          path: op.path,
          method,
          message: `Endpoint ${method} ${op.path} handles sensitive resources (matches keyword '${matchedKeyword}') but has no authentication or authorization constraints declared.`,
          remediation: `Protect ${method} ${op.path} with strong authentication and role-based access control (RBAC).`,
          details: { keyword: matchedKeyword },
        });
      } else if (['DELETE', 'PUT', 'PATCH'].includes(method)) {
        findings.push({
          ruleId: 'ST-003',
          title: 'State-Modifying Operation Exposed Without Authentication',
          severity: 'HIGH',
          category: 'static',
          path: op.path,
          method,
          message: `Destructive/mutating HTTP method ${method} on ${op.path} is publicly accessible without authentication.`,
          remediation: `Require authentication (JWT/Bearer or API Key) for mutating operations like ${method}.`,
        });
      }
    }

    return findings;
  },
};
