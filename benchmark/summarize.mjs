// Prints a plain-text summary of guardrail-api JSON reports produced by benchmark/run.sh.
// Usage: node benchmark/summarize.mjs <report.json> [<report.json>...]
import { readFileSync, existsSync } from 'node:fs';
import { basename } from 'node:path';

for (const file of process.argv.slice(2)) {
  const name = basename(file, '.json');
  const exitFile = file.replace(/\.json$/, '.exit-code');
  const exitCode = existsSync(exitFile) ? readFileSync(exitFile, 'utf8').trim() : '?';
  const report = JSON.parse(readFileSync(file, 'utf8'));
  const s = report.summary ?? {};

  console.log(`\n### ${name} (exit code ${exitCode})`);
  console.log(
    `operations: ${report.totalOperations}  findings: ${s.total} ` +
      `(critical ${s.critical}, high ${s.high}, medium ${s.medium}, low ${s.low}, info ${s.info})`
  );

  const scope = report.dynamicScope;
  if (scope) {
    console.log(`dynamic mode: ${scope.mode}  skipped operations: ${scope.skippedOperations?.length ?? 0}`);
  }
  const req = report.coverage?.requests;
  if (req) {
    console.log(
      `requests: sent ${req.sent}, responded ${req.responded}, network errors ${req.networkErrors}, ` +
        `timeouts ${req.timeouts}, status codes ${JSON.stringify(req.statusCodes)}, ` +
        `inconclusive ${report.coverage.inconclusive?.length ?? 0}`
    );
  }
  if (report.errors?.length) console.log(`errors: ${JSON.stringify(report.errors)}`);

  const byRule = {};
  for (const f of report.findings ?? []) byRule[f.ruleId] = (byRule[f.ruleId] ?? 0) + 1;
  console.log(`by rule: ${Object.entries(byRule).map(([r, n]) => `${r}=${n}`).join(' ')}`);

  for (const f of report.findings ?? []) {
    console.log(`  ${f.ruleId.padEnd(6)} ${f.severity.padEnd(8)} ${`${f.method ?? '(any)'} ${f.path}`.padEnd(38)} ${f.title}`);
  }
}
