import { toJsonPointer } from '../../parser/source-map.js';
import type { Finding, Severity, StaticContext, StaticRule } from '../types.js';
import { securitySchemePointer, usedSecuritySchemeNames } from './security-schemes.js';

export const TITLE_IMPLICIT_FLOW = 'Deprecated OAuth2 Implicit Flow';
export const TITLE_PASSWORD_FLOW = 'Deprecated OAuth2 Resource Owner Password Credentials Flow';
export const TITLE_BASIC_AUTH = 'HTTP Basic Authentication Scheme';

type WeakKind = 'implicit' | 'password' | 'basic';

const WEAKNESS: Record<WeakKind, { title: string; severity: Severity; message: string; remediation: string }> = {
  implicit: {
    title: TITLE_IMPLICIT_FLOW,
    severity: 'HIGH',
    message:
      'uses the OAuth2 implicit flow, which returns access tokens in the redirect URL fragment (exposed to browser history, ' +
      'Referer headers and token injection) without sender constraint. The OAuth 2.0 Security BCP (RFC 9700) says it SHOULD NOT be used and OAuth 2.1 removes it.',
    remediation: 'Replace the implicit flow with the authorization code flow plus PKCE (RFC 7636).',
  },
  password: {
    title: TITLE_PASSWORD_FLOW,
    severity: 'HIGH',
    message:
      'uses the OAuth2 resource owner password credentials (ROPC) flow, which hands the user\'s password to the client application ' +
      'and cannot support MFA or phishing-resistant login. The OAuth 2.0 Security BCP (RFC 9700) says it MUST NOT be used and OAuth 2.1 removes it.',
    remediation:
      'Use the authorization code flow plus PKCE for user-facing clients, or the client credentials flow for machine-to-machine access.',
  },
  basic: {
    title: TITLE_BASIC_AUTH,
    severity: 'MEDIUM',
    message:
      'uses HTTP Basic authentication: the reusable username and password travel (base64-encoded, not encrypted) on every request, ' +
      'with no expiry, scoping or revocation, and are trivially exposed by any TLS termination point or log that captures headers.',
    remediation:
      'Prefer short-lived, scoped tokens (OAuth2/OIDC bearer tokens) or per-client API keys; if Basic must stay, restrict it to HTTPS and machine clients with rotated credentials.',
  },
};

/** Weak mechanisms declared by one security scheme (OpenAPI 3.x `flows` or Swagger 2.0 `flow`). */
function weakKindsOf(scheme: any): WeakKind[] {
  if (!scheme || typeof scheme !== 'object') return [];
  const type = String(scheme.type ?? '').toLowerCase();
  const kinds: WeakKind[] = [];
  if (type === 'oauth2') {
    if (scheme.flows && typeof scheme.flows === 'object') {
      if (scheme.flows.implicit) kinds.push('implicit');
      if (scheme.flows.password) kinds.push('password');
    }
    if (scheme.flow === 'implicit') kinds.push('implicit');
    if (scheme.flow === 'password') kinds.push('password');
  } else if (type === 'basic' || (type === 'http' && String(scheme.scheme ?? '').toLowerCase() === 'basic')) {
    kinds.push('basic');
  }
  return kinds;
}

export const weakAuthFlowsRule: StaticRule = {
  id: 'ST-005',
  name: 'Weak OAuth2 Flows',
  description:
    'Flags security schemes based on the deprecated OAuth2 implicit and password (ROPC) flows, and HTTP Basic authentication',
  defaultSeverity: 'HIGH',
  owasp: ['API2:2023'],
  run(context: StaticContext): Finding[] {
    const findings: Finding[] = [];
    const { spec } = context;
    const used = usedSecuritySchemeNames(spec);

    for (const [name, scheme] of Object.entries<any>(spec.securitySchemes ?? {})) {
      for (const kind of weakKindsOf(scheme)) {
        const weakness = WEAKNESS[kind];
        const isUsed = used.has(name);
        // A scheme that is defined but never required is dead configuration: still worth cleaning up, but LOW.
        const severity: Severity = isUsed ? weakness.severity : 'LOW';
        const pointer = securitySchemePointer(spec, name);
        if (kind !== 'basic' && scheme.flows?.[kind]) pointer.push('flows', kind);

        findings.push({
          ruleId: 'ST-005',
          title: weakness.title,
          severity,
          category: 'static',
          message:
            `Security scheme '${name}' ${weakness.message}` +
            (isUsed ? '' : ' The scheme is defined but not referenced by any security requirement.'),
          remediation: weakness.remediation,
          details: { scheme: name, mechanism: kind, used: isUsed, specPointer: toJsonPointer(pointer) },
        });
      }
    }

    return findings;
  },
};
