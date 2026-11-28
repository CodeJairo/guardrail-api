import {
  buildEndpointUrl,
  describeNetworkError,
  isNetworkError,
  isSafeMethod,
} from '../../engine/http-client.js';
import { resolvePathParams } from '../../engine/sample-values.js';
import type { DynamicContext, DynamicRule, Finding } from '../types.js';

export const unauthenticatedProbeRule: DynamicRule = {
  id: 'DY-001',
  name: 'Missing Authentication Enforcement',
  description: 'Verifies that operations marked with security schemes properly reject unauthenticated requests with HTTP 401 or 403',
  defaultSeverity: 'CRITICAL',
  owasp: ['API2:2023'],
  async run(context: DynamicContext): Promise<Finding[]> {
    const findings: Finding[] = [];
    const { spec, client } = context;

    // Filter operations that declare security (and, in safe mode, only non state-changing ones)
    const securedOperations = spec.operations.filter(
      (op) =>
        op.security &&
        op.security.length > 0 &&
        (client.allowDestructive || isSafeMethod(op.method))
    );

    for (const op of securedOperations) {
      const url = buildEndpointUrl(op.path, resolvePathParams(op, context.pathParams));
      const method = op.method.toUpperCase();

      try {
        const response = await client.request({
          method: op.method,
          url,
          // Strip every credential header the user configured (-H / customHeaders)
          withoutCredentials: true,
          headers: {
            'Content-Type': 'application/json',
          },
          data: ['post', 'put', 'patch'].includes(op.method) ? {} : undefined,
        });

        // 404/405 means the probe never reached the protected handler (wrong sample id,
        // routing mismatch...): we cannot tell whether auth is enforced.
        if (response.status === 404 || response.status === 405) {
          context.reportInconclusive?.({
            ruleId: 'DY-001',
            method,
            path: op.path,
            reason: `HTTP ${response.status}`,
            statusCode: response.status,
          });
          continue;
        }

        // If API responds with 2xx, authentication is completely missing or bypassed
        if (response.status >= 200 && response.status < 300) {
          findings.push({
            ruleId: 'DY-001',
            title: 'Authentication Bypass / Unprotected Secured Endpoint',
            severity: 'CRITICAL',
            category: 'dynamic',
            path: op.path,
            method,
            message: `Endpoint ${method} ${op.path} is documented to require authentication (${op.security?.map((s) => s.name).join(', ')}), but returned HTTP ${response.status} OK when accessed without credentials.`,
            remediation: 'Enforce authentication middleware on this route to ensure requests without valid tokens return HTTP 401 Unauthorized or 403 Forbidden.',
            reproduction: `curl -i -X ${method} "${context.targetUrl.replace(/\/+$/, '')}${url}"`,
            details: {
              statusCode: response.status,
              securityRequirements: op.security,
            },
          });
        }
      } catch (err) {
        if (!isNetworkError(err)) throw err;
        // Connection failure / timeout: no verdict, keep scanning the remaining operations
        context.reportInconclusive?.({
          ruleId: 'DY-001',
          method,
          path: op.path,
          reason: `network error: ${describeNetworkError(err)}`,
        });
      }
    }

    return findings;
  },
};
