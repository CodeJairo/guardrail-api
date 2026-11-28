import { toJsonPointer } from '../../parser/source-map.js';
import type { Finding, Severity, StaticContext, StaticRule } from '../types.js';
import { securitySchemePointer, usedSecuritySchemeNames } from './security-schemes.js';

export const TITLE_INSECURE_SERVER = 'API Server Declared Over Unencrypted Transport';
export const TITLE_API_KEY_IN_QUERY = 'API Key Transmitted in Query String';

const HTTP_METHODS = ['get', 'post', 'put', 'delete', 'patch', 'options', 'head'] as const;

/** Suffixes of hosts that never leave the developer machine or are reserved for docs/tests (RFC 2606/6761/6762). */
const LOCAL_HOST_SUFFIXES = ['.localhost', '.local', '.test', '.example', '.invalid'];
/** Second-level domains reserved for documentation (RFC 2606): placeholders, not real deployments. */
const DOCUMENTATION_DOMAINS = ['example.com', 'example.org', 'example.net'];

/** True for loopback/local/reserved hosts, where plain HTTP is not a real exposure. */
export function isLocalOrReservedHost(hostname: string): boolean {
  const host = hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  if (host === 'localhost' || host === '::1' || host === '0.0.0.0' || /^127\.\d+\.\d+\.\d+$/.test(host)) {
    return true;
  }
  if (LOCAL_HOST_SUFFIXES.some((suffix) => host.endsWith(suffix))) return true;
  return DOCUMENTATION_DOMAINS.some((domain) => host === domain || host.endsWith(`.${domain}`));
}

interface ResolvedServer {
  url: string;
  protocol: string;
  hostname: string;
}

/**
 * Resolves an OpenAPI 3 server URL template with its variables' defaults.
 * Relative URLs and URLs whose host cannot be resolved are skipped (undefined).
 */
function resolveServerUrl(server: any): ResolvedServer | undefined {
  if (!server || typeof server.url !== 'string') return undefined;
  let unresolved = false;
  const url = server.url.replace(/\{([^}]+)\}/g, (_match: string, name: string) => {
    const value = server.variables?.[name]?.default;
    if (typeof value !== 'string') {
      unresolved = true;
      return 'unresolved';
    }
    return value;
  });
  if (unresolved || !/^[a-z][a-z0-9+.-]*:\/\//i.test(url)) return undefined;
  try {
    const parsed = new URL(url);
    return { url: server.url, protocol: parsed.protocol, hostname: parsed.hostname };
  } catch {
    return undefined;
  }
}

function isPlaintextProtocol(protocol: string): boolean {
  return protocol === 'http:' || protocol === 'ws:';
}

export const insecureTransportRule: StaticRule = {
  id: 'ST-004',
  name: 'Insecure Transport',
  description:
    'Flags API servers declared over plain HTTP for non-local hosts and API keys sent in the query string, where credentials and data can be intercepted or end up in logs',
  defaultSeverity: 'HIGH',
  owasp: ['API8:2023'],
  run(context: StaticContext): Finding[] {
    const findings: Finding[] = [];
    const { spec } = context;
    const raw = spec.raw as any;

    // 1. Servers (OpenAPI 3.x: root, path item and operation level)
    if (spec.version !== '2.0') {
      const checkServers = (servers: unknown, pointerBase: string[], path?: string, method?: string) => {
        if (!Array.isArray(servers)) return;
        const resolved = servers.map(resolveServerUrl);
        resolved.forEach((server, index) => {
          if (!server || !isPlaintextProtocol(server.protocol) || isLocalOrReservedHost(server.hostname)) return;
          // http offered next to an https server for the same host: downgrade risk rather than the only option
          const hasHttpsAlternative = resolved.some(
            (other) => other && other.hostname === server.hostname && !isPlaintextProtocol(other.protocol)
          );
          const severity: Severity = hasHttpsAlternative ? 'MEDIUM' : 'HIGH';
          findings.push({
            ruleId: 'ST-004',
            title: TITLE_INSECURE_SERVER,
            severity,
            category: 'static',
            path,
            method,
            message:
              `Server '${server.url}' uses unencrypted ${server.protocol.replace(':', '').toUpperCase()} for host '${server.hostname}'` +
              (hasHttpsAlternative ? ' (an HTTPS server is also declared, so clients may be downgraded).' : '.') +
              ' Credentials, tokens and response data can be read or modified in transit.',
            remediation:
              'Serve the API over HTTPS/WSS only, remove the plain HTTP server entry and redirect or reject plaintext requests (with HSTS).',
            details: { url: server.url, host: server.hostname, specPointer: toJsonPointer([...pointerBase, index]) },
          });
        });
      };

      checkServers(raw?.servers, ['servers']);
      for (const [pathStr, pathItem] of Object.entries<any>(raw?.paths ?? {})) {
        if (!pathItem || typeof pathItem !== 'object') continue;
        checkServers(pathItem.servers, ['paths', pathStr, 'servers'], pathStr);
        for (const method of HTTP_METHODS) {
          const op = pathItem[method];
          if (op && typeof op === 'object') {
            checkServers(op.servers, ['paths', pathStr, method, 'servers'], pathStr, method.toUpperCase());
          }
        }
      }
    } else if (Array.isArray(raw?.schemes) && typeof raw?.host === 'string') {
      // 2. Swagger 2.0: explicit `schemes` only (when omitted, clients use the scheme the spec was served with)
      const schemes = raw.schemes.map((s: unknown) => String(s).toLowerCase());
      const hostname = raw.host.replace(/:\d+$/, '');
      const plaintext = schemes.filter((s: string) => s === 'http' || s === 'ws');
      if (plaintext.length > 0 && !isLocalOrReservedHost(hostname)) {
        const hasHttpsAlternative = schemes.some((s: string) => s === 'https' || s === 'wss');
        findings.push({
          ruleId: 'ST-004',
          title: TITLE_INSECURE_SERVER,
          severity: hasHttpsAlternative ? 'MEDIUM' : 'HIGH',
          category: 'static',
          message:
            `The specification declares plaintext scheme(s) ${plaintext.map((s: string) => `'${s}'`).join(', ')} for host '${raw.host}'` +
            (hasHttpsAlternative ? ' alongside HTTPS, so clients may be downgraded.' : '.') +
            ' Credentials, tokens and response data can be read or modified in transit.',
          remediation: "Declare only 'https' (or 'wss') in 'schemes' and reject or redirect plaintext requests (with HSTS).",
          details: { host: raw.host, schemes, specPointer: toJsonPointer(['schemes']) },
        });
      }
    }

    // 3. API keys in the query string end up in access logs, proxies, browser history and Referer headers
    const used = usedSecuritySchemeNames(spec);
    for (const [name, scheme] of Object.entries<any>(spec.securitySchemes ?? {})) {
      if (!scheme || scheme.type !== 'apiKey' || scheme.in !== 'query') continue;
      const isUsed = used.has(name);
      findings.push({
        ruleId: 'ST-004',
        title: TITLE_API_KEY_IN_QUERY,
        severity: isUsed ? 'MEDIUM' : 'LOW',
        category: 'static',
        message:
          `Security scheme '${name}' sends the API key in the query parameter '${scheme.name}'. URLs are recorded in server and proxy ` +
          'access logs, browser history and Referer headers, so the credential leaks even over HTTPS' +
          (isUsed ? '.' : ' (the scheme is defined but not referenced by any security requirement).'),
        remediation: `Send the API key in a request header (e.g. 'in: header', name 'X-API-Key') or use the Authorization header instead of the query string.`,
        details: { scheme: name, queryParameter: scheme.name, used: isUsed, specPointer: toJsonPointer(securitySchemePointer(spec, name)) },
      });
    }

    return findings;
  },
};
