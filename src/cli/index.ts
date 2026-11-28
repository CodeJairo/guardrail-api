import { realpathSync } from 'node:fs';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { Command, type CommanderError } from 'commander';
import { createAuditCommand } from './commands/audit.js';
import { EXIT_CODES } from '../engine/runner.js';

/** Usage errors (unknown option, missing --spec...) exit with 2; --help/--version keep 0. */
function exitOnCommanderError(err: CommanderError): never {
  process.exit(err.exitCode === 0 ? EXIT_CODES.PASSED : EXIT_CODES.SCANNER_ERROR);
}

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
    .version(readPackageVersion())
    .exitOverride(exitOnCommanderError);

  program.addCommand(createAuditCommand().exitOverride(exitOnCommanderError));

  return program;
}

export function runCli(): void {
  const cli = createCli();
  cli.parse(process.argv);
}

/**
 * True when this module is the process entry point (e.g. `tsx src/cli/index.ts`).
 * Compares real paths, so symlinks are resolved. The published binary does not rely
 * on this: bin/guardrail.js calls runCli() explicitly, because npx, global installs
 * and npm scripts invoke it through a node_modules/.bin symlink.
 */
function isEntryPoint(): boolean {
  const entry = process.argv[1];
  if (!entry) return false;
  try {
    return realpathSync(entry) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (isEntryPoint()) {
  runCli();
}
