import pc from 'picocolors';
import Table from 'cli-table3';
import { getScannerProblems, type AuditReport } from '../engine/runner.js';
import { buildCoverageWarnings, formatRequestSummary } from './coverage.js';
import { findingOwaspCategories } from '../rules/registry.js';
import type { Finding, Severity } from '../rules/types.js';

export function formatSeverityBadge(severity: Severity): string {
  switch (severity) {
    case 'CRITICAL':
      return pc.bgRed(pc.white(pc.bold(' CRITICAL ')));
    case 'HIGH':
      return pc.red(pc.bold(' HIGH '));
    case 'MEDIUM':
      return pc.yellow(pc.bold(' MEDIUM '));
    case 'LOW':
      return pc.cyan(pc.bold(' LOW '));
    case 'INFO':
      return pc.gray(' INFO ');
  }
}

/** Lines describing suppressed/baselined findings, so nothing is hidden silently. */
export function formatSuppressionLines(report: AuditReport): string[] {
  const lines: string[] = [];
  const suppressed = report.suppressed;
  if (suppressed) {
    const { configRule, configEndpoint, inline } = suppressed.byReason;
    const ignored = configRule + configEndpoint + inline;
    if (ignored > 0) {
      const parts = [
        configRule > 0 ? `${configRule} by config rule ignore` : '',
        configEndpoint > 0 ? `${configEndpoint} by config endpoint ignore` : '',
        inline > 0 ? `${inline} by inline x-guardrail-ignore` : '',
      ].filter(Boolean);
      lines.push(`${ignored} finding(s) ignored (${parts.join(', ')}); not counted in the summary.`);
    }
  }
  if (report.baseline) {
    lines.push(
      `${report.baseline.findings.length} finding(s) suppressed by baseline` +
        (report.baseline.file ? ` (${report.baseline.file})` : '') +
        '.'
    );
    if (report.baseline.stale.length > 0) {
      lines.push(
        `${report.baseline.stale.length} baseline entr${report.baseline.stale.length === 1 ? 'y' : 'ies'} ` +
          'no longer detected (fixed?). Run with --update-baseline to refresh the baseline.'
      );
    }
  }
  return lines;
}

function printSuppressionSummary(report: AuditReport): void {
  const lines = formatSuppressionLines(report);
  if (lines.length === 0) return;
  for (const line of lines) {
    console.log(pc.dim(`ℹ️  ${line}`));
  }
  console.log('');
}

export function printConsoleReport(report: AuditReport, failed: boolean, failThreshold: Severity): void {
  console.log('\n' + pc.bold(pc.cyan('━'.repeat(70))));
  console.log(pc.bold(pc.cyan('🛡️  GUARDRAIL API SECURITY AUDIT')));
  console.log(pc.bold(pc.cyan('━'.repeat(70))));

  console.log(`${pc.bold('Specification:')}  ${pc.white(report.specTitle)} (${pc.dim(report.specSource)})`);
  console.log(`${pc.bold('OpenAPI Version:')} ${report.specVersion}`);
  if (report.targetUrl) {
    console.log(`${pc.bold('Target API:')}     ${pc.green(report.targetUrl)}`);
  }
  console.log(`${pc.bold('Duration:')}       ${report.durationMs}ms`);
  console.log(`${pc.bold('Operations:')}     ${report.totalOperations} endpoints analyzed`);
  if (report.dynamicScope) {
    const { mode, skippedOperations } = report.dynamicScope;
    if (mode === 'destructive') {
      console.log(`${pc.bold('Dynamic mode:')}   ${pc.yellow('destructive (all HTTP methods probed)')}`);
    } else {
      console.log(`${pc.bold('Dynamic mode:')}   ${pc.green('safe (GET/HEAD/OPTIONS only)')}`);
      if (skippedOperations.length > 0) {
        console.log(
          pc.dim(
            `                ${skippedOperations.length} state-changing operation(s) not probed. ` +
              'Use --allow-destructive against a disposable environment to include them.'
          )
        );
      }
    }
    // `?? []`: reports built outside runAudit (or by older versions) may lack these fields
    const excluded = report.dynamicScope.excludedOperations ?? [];
    const disabled = report.dynamicScope.disabledRules ?? [];
    if (excluded.length > 0) {
      console.log(pc.dim(`                ${excluded.length} operation(s) excluded from probing by ignore.endpoints.`));
    }
    if (disabled.length > 0) {
      console.log(pc.dim(`                Dynamic rule(s) disabled by config or spec: ${disabled.join(', ')}.`));
    }
  }
  if (report.coverage) {
    console.log(`${pc.bold('Requests:')}       ${formatRequestSummary(report.coverage)}`);
    for (const warning of buildCoverageWarnings(report.coverage)) {
      console.log(pc.yellow(`⚠️  ${warning}`));
    }
    for (const entry of report.coverage.inconclusive) {
      console.log(pc.dim(`     ${entry.ruleId} ${entry.method} ${entry.path}: ${entry.reason}`));
    }
    for (const skipped of report.coverage.skippedRules ?? []) {
      console.log(
        pc.dim(`ℹ️  ${skipped.ruleId} skipped: ${skipped.reason}${skipped.hint ? ` — ${skipped.hint}` : ''}.`)
      );
    }
  }
  if (report.errors?.length > 0) {
    console.log(pc.red(pc.bold(`\n${report.errors.length} rule(s) failed to execute:`)));
    for (const e of report.errors) {
      console.log(pc.red(`   [${e.ruleId}] ${e.ruleName}: ${e.message}`));
    }
  }
  console.log('');

  const scannerProblems = getScannerProblems(report);

  // Summary Metrics Table
  const table = new Table({
    head: [
      pc.bold(pc.red('CRITICAL')),
      pc.bold(pc.redBright('HIGH')),
      pc.bold(pc.yellow('MEDIUM')),
      pc.bold(pc.cyan('LOW')),
      pc.bold(pc.gray('INFO')),
      pc.bold('TOTAL'),
    ],
    colWidths: [12, 10, 11, 10, 10, 10],
  });

  table.push([
    report.summary.critical > 0 ? pc.bold(pc.red(report.summary.critical.toString())) : pc.green('0'),
    report.summary.high > 0 ? pc.bold(pc.redBright(report.summary.high.toString())) : pc.green('0'),
    report.summary.medium > 0 ? pc.bold(pc.yellow(report.summary.medium.toString())) : pc.green('0'),
    report.summary.low > 0 ? pc.bold(pc.cyan(report.summary.low.toString())) : pc.green('0'),
    report.summary.info.toString(),
    pc.bold(report.summary.total.toString()),
  ]);

  console.log(table.toString() + '\n');

  printSuppressionSummary(report);

  // Print Findings
  if (report.findings.length === 0 && scannerProblems.length > 0) {
    console.log(pc.yellow(pc.bold('No security issues detected, but the audit is incomplete (see warnings above).')));
  } else if (report.findings.length === 0) {
    console.log(pc.green(pc.bold('✨ No security issues detected. Your API specification and endpoints look secure!')));
  } else {
    console.log(pc.bold(pc.underline('Security Findings:\n')));

    // Sort by severity (Critical first)
    const severityOrder: Record<Severity, number> = {
      CRITICAL: 5,
      HIGH: 4,
      MEDIUM: 3,
      LOW: 2,
      INFO: 1,
    };

    const sortedFindings = [...report.findings].sort(
      (a, b) => severityOrder[b.severity] - severityOrder[a.severity]
    );

    for (const finding of sortedFindings) {
      const badge = formatSeverityBadge(finding.severity);
      const endpoint = finding.path ? `${pc.bold(finding.method || '')} ${finding.path}` : 'Specification Root';
      const loc = finding.location
        ? `${endpoint} ${pc.dim(`(line ${finding.location.line}, col ${finding.location.column})`)}`
        : endpoint;
      
      const owasp = findingOwaspCategories(finding);
      const owaspTag = owasp.length > 0 ? ` ${pc.magenta(`OWASP ${owasp.join(', ')}`)}` : '';
      console.log(`${badge} [${pc.dim(finding.ruleId)}] ${pc.bold(finding.title)}${owaspTag}`);
      console.log(`   ${pc.dim('Location:')}     ${loc}`);
      console.log(`   ${pc.dim('Category:')}     ${finding.category}`);
      console.log(`   ${pc.dim('Description:')}  ${finding.message}`);
      console.log(`   ${pc.green('Remediation:')}  ${finding.remediation}`);
      if (finding.reproduction) {
        console.log(`   ${pc.yellow('cURL Replay:')}  ${pc.cyan(finding.reproduction)}`);
      }
      if (finding.details && Object.keys(finding.details).length > 0) {
        console.log(`   ${pc.dim('Details:')}      ${JSON.stringify(finding.details)}`);
      }
      console.log('');
    }
  }

  // Final CI/CD Status
  console.log(pc.bold(pc.cyan('━'.repeat(70))));
  if (scannerProblems.length > 0) {
    console.log(pc.yellow(pc.bold('⚠️  AUDIT INCOMPLETE (exit code 2): the scanner could not run completely.')));
    for (const problem of scannerProblems) {
      console.log(pc.yellow(`   - ${problem}`));
    }
  } else if (failed) {
    console.log(
      pc.red(pc.bold(`❌ AUDIT FAILED: Security findings equal or exceed threshold '${failThreshold}'.`))
    );
  } else {
    console.log(pc.green(pc.bold('✅ AUDIT PASSED: No security issues exceeding threshold were found.')));
  }
  console.log(pc.bold(pc.cyan('━'.repeat(70))) + '\n');
}
