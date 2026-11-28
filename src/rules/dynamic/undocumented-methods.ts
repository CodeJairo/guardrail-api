import { buildEndpointUrl, isNetworkError, isSafeMethod } from '../../engine/http-client.js';
import { resolvePathParams } from '../../engine/sample-values.js';
import type { DynamicContext, DynamicRule, Finding, NormalizedOperation } from '../types.js';
import { fullUrl, isSuccess, UNKNOWN_ROUTE, type ProbeResponse } from './helpers.js';

const RULE_ID = 'DY-008';

/**
 * Methods probed when a path does not document them. HEAD and OPTIONS are left
 * out: HEAD mirrors GET and OPTIONS answers CORS preflights by design.
 */
const SAFE_CANDIDATES = ['get'];
const STATE_CHANGING_CANDIDATES = ['post', 'put', 'patch', 'delete'];

export const undocumentedMethodsRule: DynamicRule = {
  id: RULE_ID,
  name: 'Undocumented HTTP Methods',
  description:
    'Sends HTTP methods that a documented path does not declare and reports those the API accepts with 2xx (shadow functionality outside the documented inventory), plus TRACE (Cross-Site Tracing)',
  defaultSeverity: 'MEDIUM',
  owasp: ['API9:2023', 'API5:2023'],
  async run(context: DynamicContext): Promise<Finding[]> {
    const findings: Finding[] = [];
    const { spec, client } = context;

    const byPath = new Map<string, NormalizedOperation[]>();
    for (const op of spec.operations) {
      byPath.set(op.path, [...(byPath.get(op.path) ?? []), op]);
    }

    const send = async (method: string, url: string): Promise<ProbeResponse | undefined> => {
      try {
        return await client.request({
          method,
          url,
          ...(['post', 'put', 'patch'].includes(method) && {
            headers: { 'Content-Type': 'application/json' },
            data: {},
          }),
        });
      } catch (err) {
        // Network dropouts are tracked in the client request stats
        if (!isNetworkError(err)) throw err;
        return undefined;
      }
    };

    // Control request per method: an API (or SPA fallback) that answers 2xx on a route
    // that cannot exist would make every undocumented method look accepted.
    const catchAll = new Map<string, boolean>();
    const acceptsAnything = async (method: string): Promise<boolean> => {
      if (!catchAll.has(method)) {
        const res = await send(method, UNKNOWN_ROUTE);
        catchAll.set(method, res === undefined || isSuccess(res.status));
      }
      return catchAll.get(method)!;
    };

    const candidates = [...SAFE_CANDIDATES, ...(client.allowDestructive ? STATE_CHANGING_CANDIDATES : [])];

    for (const [path, ops] of byPath) {
      const documented = new Set<string>(ops.map((o) => o.method));
      // A path documenting HEAD implicitly answers GET
      if (documented.has('head')) documented.add('get');
      const parameters = ops.flatMap((o) => o.parameters);
      const url = buildEndpointUrl(path, resolvePathParams({ path, parameters }, context.pathParams));

      for (const method of candidates) {
        if (documented.has(method)) continue;
        if (!client.allowDestructive && !isSafeMethod(method)) continue;
        if (await acceptsAnything(method)) continue;

        const res = await send(method, url);
        if (!res || !isSuccess(res.status)) continue; // 404/405/501 (or 401/403): not exposed

        const upper = method.toUpperCase();
        const stateChanging = !isSafeMethod(method);
        findings.push({
          ruleId: RULE_ID,
          title: `Undocumented ${upper} Method Accepted`,
          severity: stateChanging ? 'HIGH' : 'MEDIUM',
          category: 'dynamic',
          path,
          method: upper,
          message:
            `${path} only documents ${[...new Set(ops.map((o) => o.method.toUpperCase()))].join(', ')}, ` +
            `but ${upper} ${url} answered HTTP ${res.status}. Undocumented handlers escape review, ` +
            'documentation-driven security controls and API inventory.',
          remediation:
            `Remove the ${upper} handler if it is not meant to exist (answer 405 Method Not Allowed), ` +
            'or document it in the specification with its security requirements.',
          reproduction: `curl -i -X ${upper} "${fullUrl(context.targetUrl, url)}"`,
          details: {
            statusCode: res.status,
            documentedMethods: ops.map((o) => o.method.toUpperCase()),
          },
        });
      }
    }

    // TRACE echoes the request (Cross-Site Tracing). Safe mode is strictly
    // GET/HEAD/OPTIONS, so it is only sent with --allow-destructive, once per audit.
    const firstPath = byPath.keys().next().value as string | undefined;
    if (client.allowDestructive && firstPath) {
      const ops = byPath.get(firstPath)!;
      const url = buildEndpointUrl(
        firstPath,
        resolvePathParams({ path: firstPath, parameters: ops.flatMap((o) => o.parameters) }, context.pathParams)
      );
      let res: ProbeResponse | undefined;
      try {
        res = await client.request({ method: 'trace', url });
      } catch {
        // Some HTTP clients refuse to send TRACE at all: the check is then not applicable
        res = undefined;
      }
      if (res && isSuccess(res.status)) {
        findings.push({
          ruleId: RULE_ID,
          title: 'TRACE Method Enabled (Cross-Site Tracing)',
          severity: 'MEDIUM',
          category: 'dynamic',
          path: firstPath,
          method: 'TRACE',
          message: `TRACE ${url} answered HTTP ${res.status}. TRACE echoes request headers back, which can expose cookies and credentials to injected scripts (XST).`,
          remediation: 'Disable the TRACE method on the web server, reverse proxy and framework (answer 405).',
          reproduction: `curl -i -X TRACE "${fullUrl(context.targetUrl, url)}"`,
          details: { statusCode: res.status },
        });
      }
    }

    return findings;
  },
};
