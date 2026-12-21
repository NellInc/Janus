#!/usr/bin/env node
/**
 * Execute a JANUS-AOT lifted WASI Preview 2 component (`wasi:cli/command@0.2.0`)
 * transpiled to ES modules by `@bytecodealliance/jco`.
 *
 * Usage:
 *   node ./run_component.mjs [path/to/transpiled_entry.js]
 */
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const entryArg = process.argv[2] || './dist/guest.component.js';
const entryUrl = pathToFileURL(path.resolve(entryArg)).href;

const mod = await import(entryUrl);
if (!mod.run || typeof mod.run.run !== 'function') {
  console.error('Expected a wasi:cli/command@0.2.0 component exporting run.run()');
  process.exit(2);
}

mod.run.run();
