import { createHash } from 'node:crypto';
import type { Finding } from '../rules/types.js';

/**
 * Stable identity of a finding across runs. Only identity fields are hashed
 * (never volatile data such as status codes, timings or messages), so the same
 * issue keeps the same fingerprint between scans. Used by SARIF
 * `partialFingerprints` and by the baseline file.
 */
export function fingerprintFinding(finding: Finding): string {
  const parameter =
    typeof finding.details?.parameter === 'string'
      ? finding.details.parameter
      : typeof finding.details?.queryParam === 'string'
        ? finding.details.queryParam
        : '';

  const identity = [
    finding.ruleId,
    (finding.method ?? '').toUpperCase(),
    finding.path ?? '',
    finding.title,
    parameter,
  ].join('|');

  return createHash('sha256').update(identity).digest('hex').slice(0, 32);
}
