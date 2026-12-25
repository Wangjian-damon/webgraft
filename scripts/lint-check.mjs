#!/usr/bin/env node
/**
 * Release Hygiene & Invariant Gate (`npm run lint:check`).
 * Checks:
 *  1. Node syntax check (`node --check`) on every .mjs file in bin/, src/, scripts/, test/
 *  2. Version sync across package.json, CLI --help, MCP serverInfo, and IR schemaVersion
 *  3. Strict 1-dependency runtime purity (only `oxc-parser` in package.json dependencies)
 *  4. MCP tool schema token budget (< 4800 chars)
 */

import fs from 'node:fs/promises';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { createMcpHandler } from '../src/mcp/server.mjs';
import { mergeCapabilities } from '../src/ir/schema.mjs';

const execFileAsync = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

async function collectMjsFiles(dir, out = []) {
  let entries;
  try {
    entries = await fs.readdir(dir, { withFileTypes: true });
  } catch {
    return out;
  }
  for (const e of entries) {
    if (e.name === 'node_modules' || e.name === '.git' || e.name === 'coverage') continue;
    const abs = path.join(dir, e.name);
    if (e.isDirectory()) await collectMjsFiles(abs, out);
    else if (e.isFile() && e.name.endsWith('.mjs')) out.push(abs);
  }
  return out;
}

async function main() {
  const errors = [];

  // 1. Syntax check every .mjs file
  const files = [];
  for (const sub of ['bin', 'src', 'scripts', 'test', 'bench']) {
    await collectMjsFiles(path.join(ROOT, sub), files);
  }
  files.sort();
  for (const f of files) {
    try {
      await execFileAsync(process.execPath, ['--check', f]);
    } catch (err) {
      errors.push(`Syntax error in ${path.relative(ROOT, f)}: ${err.stderr || err.message}`);
    }
  }

  // 2. Runtime dependency purity & version sync
  const pkg = JSON.parse(await fs.readFile(path.join(ROOT, 'package.json'), 'utf8'));
  const runtimeDeps = Object.keys(pkg.dependencies || {});
  if (runtimeDeps.length !== 1 || runtimeDeps[0] !== 'oxc-parser') {
    errors.push(`Runtime dependencies must stay strictly ["oxc-parser"], got ${JSON.stringify(runtimeDeps)}`);
  }

  const { stdout: helpOut } = await execFileAsync(process.execPath, [path.join(ROOT, 'bin/cli.mjs'), '--help']);
  if (!helpOut.includes(`webgraft (v${pkg.version})`)) {
    errors.push(`CLI --help version mismatch: expected "webgraft (v${pkg.version})"`);
  }

  const mcp = createMcpHandler({});
  const initReply = await mcp.handleRequest({ id: 1, method: 'initialize' });
  const mcpVersion = initReply?.result?.serverInfo?.version;
  if (mcpVersion !== pkg.version) {
    errors.push(`MCP serverInfo.version (${mcpVersion}) !== package.json version (${pkg.version})`);
  }

  const sampleIr = mergeCapabilities([], { baseUrl: 'https://example.invalid' });
  if (sampleIr.schemaVersion !== pkg.version) {
    errors.push(`IR schemaVersion (${sampleIr.schemaVersion}) !== package.json version (${pkg.version})`);
  }

  const [majorMinor] = String(pkg.version).match(/^\d+\.\d+/) || [];
  const expectedUa = `webgraft/${majorMinor} (+authorized-analyzer)`;
  for (const rel of ['src/cdp/browser.mjs', 'src/extract/bundle-loader.mjs']) {
    const srcText = await fs.readFile(path.join(ROOT, rel), 'utf8');
    if (!srcText.includes(expectedUa)) {
      errors.push(`${rel} missing synced user-agent "${expectedUa}"`);
    }
  }
  const doctorSrc = await fs.readFile(path.join(ROOT, 'src/runtime/doctor.mjs'), 'utf8');
  if (!doctorSrc.includes(`schemaVersion: '${pkg.version}'`)) {
    errors.push(`src/runtime/doctor.mjs schemaVersion mismatch: expected '${pkg.version}'`);
  }
  const cacheSrc = await fs.readFile(path.join(ROOT, 'src/extract/chunk-cache.mjs'), 'utf8');
  if (!cacheSrc.includes(`'v1-${pkg.version}'`)) {
    errors.push(`src/extract/chunk-cache.mjs CHUNK_CACHE_SCHEMA_VERSION mismatch: expected 'v1-${pkg.version}'`);
  }

  // 3. MCP tool schema budget
  const toolsReply = await mcp.handleRequest({ id: 2, method: 'tools/list' });
  const tools = toolsReply?.result?.tools || [];
  const toolsChars = JSON.stringify(tools).length;
  if (tools.length !== 8) {
    errors.push(`Expected 8 MCP tools, got ${tools.length}`);
  }
  if (toolsChars >= 4800) {
    errors.push(`MCP tool schema budget exceeded: ${toolsChars} chars (limit < 4800)`);
  }
  await mcp.close();

  if (errors.length > 0) {
    console.error('lint:check FAILED:');
    for (const e of errors) console.error(`  - ${e}`);
    process.exit(1);
  }

  console.log(
    `lint:check PASSED (${files.length} .mjs files syntax-ok | version ${pkg.version} synced | deps=${runtimeDeps.join(',')} | MCP schema=${toolsChars}/4800 chars)`
  );
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
