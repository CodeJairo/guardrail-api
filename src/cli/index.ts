import { createRequire } from 'node:module';
import { Command } from 'commander';
import { createAuditCommand } from './commands/audit.js';

function readPackageVersion(): string {
  // Works from both src/cli (tsx) and dist/cli (compiled): package.json is two levels up.
  const require = createRequire(import.meta.url);
  return (require('../../package.json') as { version: string }).version;
}

export function createCli(): Command {
  const program = new Command();

  program
    .name('guardrail-api')
    .description('Automated API Security Testing CLI: Static OpenAPI Analysis & Dynamic Security Probes')
    .version(readPackageVersion());

  program.addCommand(createAuditCommand());

  return program;
}

export function runCli(): void {
  const cli = createCli();
  cli.parse(process.argv);
}

// Execute if run directly
const isDirectRun =
  process.argv[1] &&
  (process.argv[1].endsWith('guardrail.js') ||
    process.argv[1].endsWith('cli/index.ts') ||
    process.argv[1].endsWith('cli/index.js'));

if (isDirectRun) {
  runCli();
}
