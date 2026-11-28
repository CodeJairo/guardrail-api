import { Command } from 'commander';
import pc from 'picocolors';
import { determineExitCode, EXIT_CODES, runAudit } from '../../engine/runner.js';
import { handleReportOutput, type ReportFormat } from '../../reporter/index.js';
import { loadConfig } from '../../config/loader.js';
import type { Severity } from '../../rules/types.js';
import { DEFAULT_BASELINE_FILENAME, updateBaselineFromReport } from '../../engine/baseline.js';

/** Parses repeatable `Key: Value` header options into an object. */
function parseHeaderOptions(values: unknown): Record<string, string> {
  const headers: Record<string, string> = {};
  if (!Array.isArray(values)) return headers;
  for (const h of values) {
    const separatorIdx = String(h).indexOf(':');
    if (separatorIdx > 0) {
      headers[String(h).slice(0, separatorIdx).trim()] = String(h).slice(separatorIdx + 1).trim();
    }
  }
  return headers;
}

export function createAuditCommand(): Command {
  return new Command('audit')
    .description('Audit OpenAPI specification and target API for security vulnerabilities')
    .requiredOption('-s, --spec <pathOrUrl>', 'Path or URL to OpenAPI/Swagger specification (JSON or YAML)')
    .option('-t, --target <url>', 'Base URL of running API for dynamic testing')
    .option('-c, --config <path>', 'Path to .guardrailrc.json configuration file')
    .option('--static-only', 'Run only static specification analysis', false)
    .option('--dynamic-only', 'Run only dynamic API security testing', false)
    .option(
      '--allow-destructive',
      'Also send POST/PUT/PATCH/DELETE probes (may create, modify or delete data). Use only against disposable environments'
    )
    .option(
      '--fail-on <severity>',
      'Minimum severity level to trigger exit code 1 (critical, high, medium, low, info). ' +
        'Exit codes: 0 = passed, 1 = findings at/above threshold, 2 = scanner error'
    )
    .option(
      '-f, --format <format>',
      'Output format (console, json, markdown, html, sarif)',
      'console'
    )
    .option('-o, --output <path>', 'Output file path to save report')
    // No commander default: it would always override `timeout` from the config file.
    .option('--timeout <ms>', 'Request timeout in milliseconds (default: config "timeout" or 5000)')
    .option(
      '-H, --header <headers...>',
      'Custom HTTP headers in Key:Value format (e.g. -H "Authorization: Bearer token")'
    )
    .option(
      '--auth-b <headers...>',
      'Credential headers of a second identity (another user) in Key:Value format, used to test ' +
        'Broken Object Level Authorization (DY-005), e.g. --auth-b "Authorization: Bearer token-of-user-b"'
    )
    .option(
      '--baseline <file>',
      'Baseline file: findings recorded in it are reported but do not count toward --fail-on'
    )
    .option(
      '--update-baseline',
      `Write current findings to the baseline file (--baseline, config "baseline" or ${DEFAULT_BASELINE_FILENAME})`
    )
    .action(async (options) => {
      try {
        const config = loadConfig(options.config);

        const rawFailOn = options.failOn || config?.failOn || 'critical';
        const failThreshold = rawFailOn.toUpperCase() as Severity;
        const validSeverities: Severity[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];

        if (!validSeverities.includes(failThreshold)) {
          console.error(
            pc.red(`Error: Invalid --fail-on severity '${rawFailOn}'. Must be one of: ${validSeverities.join(', ')}`)
          );
          process.exit(EXIT_CODES.SCANNER_ERROR);
        }

        const validFormats: ReportFormat[] = ['console', 'json', 'markdown', 'html', 'sarif'];
        const format = options.format.toLowerCase() as ReportFormat;
        if (!validFormats.includes(format)) {
          console.error(
            pc.red(`Error: Invalid --format '${options.format}'. Must be one of: ${validFormats.join(', ')}`)
          );
          process.exit(EXIT_CODES.SCANNER_ERROR);
        }

        let timeout: number | undefined;
        if (options.timeout !== undefined) {
          timeout = Number(options.timeout);
          if (!Number.isInteger(timeout) || timeout <= 0) {
            console.error(
              pc.red(`Error: Invalid --timeout '${options.timeout}'. Must be a positive integer (milliseconds).`)
            );
            process.exit(EXIT_CODES.SCANNER_ERROR);
          }
        }

        const customHeaders = parseHeaderOptions(options.header);
        const secondaryHeaders = parseHeaderOptions(options.authB);

        const allowDestructive = Boolean(options.allowDestructive ?? config?.allowDestructive);
        if (allowDestructive && !options.staticOnly) {
          console.error(
            pc.yellow(
              '⚠️  Destructive mode enabled: dynamic probes will send POST/PUT/PATCH/DELETE requests ' +
                'that may create, modify or delete data on the target.'
            )
          );
        }

        if (format === 'console' && !options.output) {
          console.log(pc.cyan('🔍 Starting Guardrail API Security Audit...'));
        }

        let report = await runAudit({
          specPathOrUrl: options.spec,
          targetUrl: options.target,
          staticOnly: Boolean(options.staticOnly),
          dynamicOnly: Boolean(options.dynamicOnly),
          timeout,
          customHeaders,
          secondaryHeaders,
          allowDestructive,
          config: config || undefined,
          // When updating, compare against nothing: the baseline is rebuilt below.
          baseline: options.updateBaseline ? null : options.baseline,
        });

        if (options.updateBaseline) {
          report = updateBaselineFromReport(report, options.baseline ?? config?.baseline);
          // stderr keeps machine-readable stdout (json/sarif) intact
          console.error(
            pc.green(
              `Baseline updated: ${report.baseline?.findings.length ?? 0} finding(s) written to ${report.baseline?.file}`
            )
          );
        }

        const exitCode = determineExitCode(report, failThreshold);

        handleReportOutput(report, {
          format,
          outputPath: options.output,
          failed: exitCode === EXIT_CODES.FINDINGS,
          failThreshold,
        });

        if (exitCode !== EXIT_CODES.PASSED) {
          process.exit(exitCode);
        }
      } catch (err: any) {
        console.error(pc.red(`\n❌ Fatal Error: ${err.message || err}\n`));
        process.exit(EXIT_CODES.SCANNER_ERROR);
      }
    });
}
