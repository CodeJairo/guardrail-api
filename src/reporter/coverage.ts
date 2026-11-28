import type { DynamicCoverage } from '../engine/runner.js';

/** One-line summary of dynamic request statistics, e.g. "12 sent, 10 answered, 2 failed (1 timeout)". */
export function formatRequestSummary(coverage: DynamicCoverage): string {
  const { sent, responded, networkErrors, timeouts, statusCodes } = coverage.requests;
  const parts = [`${sent} sent`, `${responded} answered`];
  if (networkErrors > 0) {
    parts.push(`${networkErrors} failed${timeouts > 0 ? ` (${timeouts} timeout${timeouts === 1 ? '' : 's'})` : ''}`);
  }
  const histogram = Object.entries(statusCodes)
    .sort(([a], [b]) => Number(a) - Number(b))
    .map(([code, count]) => `${code}×${count}`)
    .join(', ');
  return histogram ? `${parts.join(', ')} — status: ${histogram}` : parts.join(', ');
}

/** Human-readable warnings about gaps in dynamic coverage. */
export function buildCoverageWarnings(coverage: DynamicCoverage): string[] {
  const warnings: string[] = [];
  const { sent, networkErrors } = coverage.requests;

  if (!coverage.targetReachable) {
    warnings.push(
      `Target unreachable: all ${sent} request(s) failed at network level. Dynamic results are not meaningful.`
    );
  } else if (networkErrors > 0) {
    warnings.push(`${networkErrors} of ${sent} request(s) failed at network level (connection error or timeout).`);
  }

  const byReason = new Map<string, number>();
  for (const entry of coverage.inconclusive) {
    const key =
      entry.statusCode !== undefined
        ? String(entry.statusCode)
        : entry.reason.startsWith('network error')
          ? 'network error'
          : 'not testable';
    byReason.set(key, (byReason.get(key) ?? 0) + 1);
  }
  if (coverage.inconclusive.length > 0) {
    const reasons = [...byReason.entries()].map(([reason, count]) => `${count}× ${reason}`).join(', ');
    const hint = [...byReason.keys()].some((k) => k === '404' || k === '405' || k === 'not testable')
      ? ' — set `pathParams` in .guardrailrc.json or add `example` values to the spec'
      : '';
    warnings.push(
      `${coverage.inconclusive.length} secured operation(s) inconclusive (${reasons})${hint}.`
    );
  }

  return warnings;
}
