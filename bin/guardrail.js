#!/usr/bin/env node
// Call the CLI explicitly: this file is usually executed through a symlink
// (node_modules/.bin/guardrail-api via npx, global installs or npm scripts).
import { runCli } from '../dist/cli/index.js';

runCli();
