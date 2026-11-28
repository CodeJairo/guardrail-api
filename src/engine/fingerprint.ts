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

  const identity: string[] = [
    finding.ruleId,
    (finding.method ?? '').toUpperCase(),
    finding.path ?? '',
    finding.title,
    parameter,
  ];
  // Root-level findings of the same rule/title are told apart by their spec location.
  // Appended only when present, so fingerprints of findings without it are unchanged.
  if (typeof finding.details?.specPointer === 'string') {
    identity.push(finding.details.specPointer);
  }

  return createHash('sha256').update(identity.join('|')).digest('hex').slice(0, 32);
}
