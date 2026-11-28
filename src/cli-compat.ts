/**
 * Backward-compatible CLI exports of the root entry. The CLI now lives in the
 * `guardrail-api/cli` subpath; these will be removed from `guardrail-api` in 3.0.
 */
import type { Command } from 'commander';
import { createCli as createCliImpl, runCli as runCliImpl } from './cli/index.js';

/** @deprecated Import `createCli` from `guardrail-api/cli`. Removed from the root entry in 3.0. */
export function createCli(): Command {
  return createCliImpl();
}

/** @deprecated Import `runCli` from `guardrail-api/cli`. Removed from the root entry in 3.0. */
export function runCli(): void {
  runCliImpl();
}
