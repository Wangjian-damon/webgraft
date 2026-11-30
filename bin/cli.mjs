#!/usr/bin/env node
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { analyzeLiveUrl, analyzeLocalDirectory } from '../src/extract/bundle-loader.mjs';
import { findOpenApiInRepo, loadOpenApiSource } from '../src/extract/openapi-loader.mjs';
import { mergeCapabilities } from '../src/ir/schema.mjs';
import { captureSessionViaCdp } from '../src/cdp/browser.mjs';
import { loadSession, saveSession, redactSession } from '../src/runtime/session-store.mjs';
import { executeCapability, verifyReadCapabilities } from '../src/runtime/executor.mjs';
import { diffCapabilityGraphs } from '../src/runtime/diff.mjs';
import { startStdioMcpServer } from '../src/mcp/server.mjs';
import { runInitSetup } from '../src/init/setup.mjs';

const __filename = fileURLToPath(import.meta.url);

function parseFlags(argv) {
  const positional = [];
  const flags = {};
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg.startsWith('--')) {
      const key = arg.slice(2);
      const next = argv[i + 1];
      if (!next || next.startsWith('--')) {
        flags[key] = true;
      } else {
        flags[key] = next;
        i += 1;
      }
    } else {
      positional.push(arg);
    }
  }
  return { positional, flags };
}

function usage() {
  console.log(`webgraft (v0.1.0) — Graft a 100x faster, self-healing pure-HTTP MCP server & CLI onto any web app

Usage:
  webgraft compile <url-or-dist-dir> [--repo <src-dir>] [--openapi <file>] [--headed | --attach 9222] [--verify] [--out capabilities.json]
  webgraft analyze <url-or-dist-dir> [--repo <src-dir>] [--openapi <file-or-url>] [--out capabilities.json] [--max-chunks 100] [--allow-cross-origin]
  webgraft capture <url> [--headed] [--attach 9222] [--wait-ms 5000] [--ir capabilities.json] [--session .webgraft/session.json]
  webgraft verify [--ir capabilities.json] [--session .webgraft/session.json] [--limit 15]
  webgraft diff <old-ir.json> <new-ir.json>
  webgraft list [--ir capabilities.json] [--filter <keyword>]
  webgraft run <capabilityId> [--ir capabilities.json] [--session .webgraft/session.json] [--args '{"k":"v"}'] [--confirm] [--mode page-fetch]
  webgraft mcp [--ir capabilities.json] [--session .webgraft/session.json]
  webgraft init [--dir .] [--name portal] [--ir capabilities.json] [--session .webgraft/session.json]
  webgraft export-config [--name portal] [--ir capabilities.json] [--session .webgraft/session.json]`);
}

async function runAnalyzePipeline(target, flags) {
  const isUrl = /^https?:\/\//i.test(target);
  const bundleRes = isUrl
    ? await analyzeLiveUrl(target, {
        maxChunks: flags['max-chunks'] ? Number(flags['max-chunks']) : 100,
        allowCrossOrigin: Boolean(flags['allow-cross-origin'])
      })
    : await analyzeLocalDirectory(target, { evidenceTag: 'bundle' });

  const allCandidates = [...bundleRes.capabilities];
  const apiBaseUrls = new Set(bundleRes.baseUrls || []);
  let repoPath;

  if (flags.repo) {
    repoPath = path.resolve(String(flags.repo));
    const repoRes = await analyzeLocalDirectory(repoPath, { evidenceTag: 'repo' });
    allCandidates.push(...repoRes.capabilities);
    for (const b of repoRes.baseUrls || []) apiBaseUrls.add(b);
    const autoOpenApi = await findOpenApiInRepo(repoPath);
    allCandidates.push(...autoOpenApi.capabilities);
    for (const b of autoOpenApi.baseUrls || []) apiBaseUrls.add(b);
  }

  if (flags.openapi) {
    const oaRes = await loadOpenApiSource(String(flags.openapi));
    allCandidates.push(...oaRes.capabilities);
    for (const b of oaRes.baseUrls || []) apiBaseUrls.add(b);
  }

  return {
    isUrl,
    bundleRes,
    allCandidates,
    meta: {
      baseUrl: isUrl ? bundleRes.baseUrl : String(flags['base-url'] || ''),
      apiBaseUrls: [...apiBaseUrls],
      bundleHash: bundleRes.bundleHash,
      chunkCount: bundleRes.chunkCount,
      repoPath
    }
  };
}

async function main() {
  const [cmd, ...rest] = process.argv.slice(2);
  if (!cmd || cmd === '--help' || cmd === '-h') {
    usage();
    return;
  }
  const { positional, flags } = parseFlags(rest);

  if (cmd === 'compile') {
    const target = positional[0];
    if (!target) throw new Error('compile requires <url-or-dist-dir>');
    const t0 = performance.now();
    const outPath = path.resolve(String(flags.out || 'capabilities.json'));
    const sessionPath = path.resolve(String(flags.session || '.webgraft/session.json'));

    const analyzed = await runAnalyzePipeline(target, flags);
    let session = await loadSession(sessionPath);
    let capturedSummary = null;

    if (analyzed.isUrl && (flags.headed || flags.attach || flags.capture)) {
      const captured = await captureSessionViaCdp(target, {
        headed: Boolean(flags.headed),
        attachPort: flags.attach ? Number(flags.attach) : undefined,
        waitMs: flags['wait-ms'] ? Number(flags['wait-ms']) : undefined,
        allowCrossOrigin: Boolean(flags['allow-cross-origin'])
      });
      session = captured.session;
      await saveSession(sessionPath, session);
      analyzed.allCandidates.push(...captured.runtimeCandidates);
      capturedSummary = {
        trafficCaptured: captured.trafficCount,
        session: redactSession(session)
      };
    }

    const ir = mergeCapabilities(analyzed.allCandidates, analyzed.meta);
    let verifyReport = null;
    if (flags.verify && analyzed.isUrl) {
      verifyReport = await verifyReadCapabilities({
        ir,
        session,
        limit: flags.limit ? Number(flags.limit) : 15
      });
    }

    await fs.writeFile(outPath, JSON.stringify(ir, null, 2), 'utf8');
    console.log(
      JSON.stringify(
        {
          ok: true,
          out: outPath,
          elapsedMs: Math.round(performance.now() - t0),
          chunksAnalyzed: analyzed.bundleRes.chunkCount,
          apiBaseUrls: ir.target.apiBaseUrls,
          stats: ir.stats,
          capture: capturedSummary || undefined,
          verify: verifyReport || undefined,
          nextStep: `node "${__filename}" init --ir "${outPath}" --session "${sessionPath}"`
        },
        null,
        2
      )
    );
    return;
  }

  if (cmd === 'analyze') {
    const target = positional[0];
    if (!target) throw new Error('analyze requires <url-or-dist-dir>');
    const t0 = performance.now();
    const analyzed = await runAnalyzePipeline(target, flags);
    const ir = mergeCapabilities(analyzed.allCandidates, analyzed.meta);

    const outPath = path.resolve(String(flags.out || 'capabilities.json'));
    await fs.writeFile(outPath, JSON.stringify(ir, null, 2), 'utf8');
    const ms = Math.round(performance.now() - t0);
    console.log(
      JSON.stringify(
        {
          ok: true,
          out: outPath,
          elapsedMs: ms,
          chunksAnalyzed: analyzed.bundleRes.chunkCount,
          apiBaseUrls: ir.target.apiBaseUrls,
          stats: ir.stats,
          capabilities: ir.capabilities.map((c) => ({
            id: c.id,
            method: c.method,
            path: c.pathTemplate,
            operation: c.operationName,
            safety: c.safety,
            confidence: c.confidence,
            evidence: c.evidence
          }))
        },
        null,
        2
      )
    );
    return;
  }

  if (cmd === 'capture') {
    const url = positional[0];
    if (!url) throw new Error('capture requires <url>');
    const irPath = path.resolve(String(flags.ir || 'capabilities.json'));
    const sessionPath = path.resolve(String(flags.session || '.webgraft/session.json'));

    const captured = await captureSessionViaCdp(url, {
      headed: Boolean(flags.headed),
      attachPort: flags.attach ? Number(flags.attach) : undefined,
      waitMs: flags['wait-ms'] ? Number(flags['wait-ms']) : undefined,
      allowCrossOrigin: Boolean(flags['allow-cross-origin'])
    });
    await saveSession(sessionPath, captured.session);

    let existingCandidates = [];
    let meta = { baseUrl: new URL(url).origin };
    try {
      const existingIr = JSON.parse(await fs.readFile(irPath, 'utf8'));
      meta = { ...meta, ...existingIr.target };
      existingCandidates = (existingIr.capabilities || []).map((c) => ({ ...c, url: c.pathTemplate }));
    } catch {
      // fresh IR
    }

    const merged = mergeCapabilities([...existingCandidates, ...captured.runtimeCandidates], meta);
    await fs.writeFile(irPath, JSON.stringify(merged, null, 2), 'utf8');
    console.log(
      JSON.stringify(
        {
          ok: true,
          ir: irPath,
          session: redactSession(captured.session),
          trafficCaptured: captured.trafficCount,
          stats: merged.stats
        },
        null,
        2
      )
    );
    return;
  }

  if (cmd === 'verify') {
    const irPath = path.resolve(String(flags.ir || 'capabilities.json'));
    const sessionPath = path.resolve(String(flags.session || '.webgraft/session.json'));
    const ir = JSON.parse(await fs.readFile(irPath, 'utf8'));
    const session = await loadSession(sessionPath);
    const report = await verifyReadCapabilities({
      ir,
      session,
      limit: flags.limit ? Number(flags.limit) : 15
    });
    await fs.writeFile(irPath, JSON.stringify(ir, null, 2), 'utf8');
    console.log(JSON.stringify(report, null, 2));
    return;
  }

  if (cmd === 'diff') {
    const [oldPath, newPath] = positional;
    if (!oldPath || !newPath) throw new Error('diff requires <old-ir.json> <new-ir.json>');
    const oldIr = JSON.parse(await fs.readFile(path.resolve(oldPath), 'utf8'));
    const newIr = JSON.parse(await fs.readFile(path.resolve(newPath), 'utf8'));
    console.log(JSON.stringify(diffCapabilityGraphs(oldIr, newIr), null, 2));
    return;
  }

  if (cmd === 'list') {
    const irPath = path.resolve(String(flags.ir || 'capabilities.json'));
    const ir = JSON.parse(await fs.readFile(irPath, 'utf8'));
    const q = String(flags.filter || '').toLowerCase();
    const list = ir.capabilities.filter((c) =>
      !q ? true : `${c.id} ${c.pathTemplate} ${c.operationName || ''}`.toLowerCase().includes(q)
    );
    console.log(JSON.stringify({ stats: ir.stats, capabilities: list }, null, 2));
    return;
  }

  if (cmd === 'run') {
    const capabilityId = positional[0];
    if (!capabilityId) throw new Error('run requires <capabilityId>');
    const irPath = path.resolve(String(flags.ir || 'capabilities.json'));
    const sessionPath = path.resolve(String(flags.session || '.webgraft/session.json'));
    const ir = JSON.parse(await fs.readFile(irPath, 'utf8'));
    const session = await loadSession(sessionPath);
    const args = flags.args ? JSON.parse(String(flags.args)) : {};

    if (flags.mode) {
      const cap = ir.capabilities.find((c) => c.id === capabilityId);
      if (cap) cap.mode = String(flags.mode);
    }

    const result = await executeCapability({
      ir,
      capabilityId,
      args,
      session,
      confirm: Boolean(flags.confirm),
      auditLogPath: path.resolve('.webgraft/audit.jsonl'),
      onPersistIr: async (updated) => fs.writeFile(irPath, JSON.stringify(updated, null, 2))
    });
    console.log(JSON.stringify(result, null, 2));
    process.exitCode = result.ok ? 0 : 1;
    return;
  }

  if (cmd === 'mcp') {
    const irPath = path.resolve(String(flags.ir || 'capabilities.json'));
    const sessionPath = path.resolve(String(flags.session || '.webgraft/session.json'));
    await startStdioMcpServer({
      irPath,
      sessionPath,
      auditLogPath: path.resolve('.webgraft/audit.jsonl')
    });
    return;
  }

  if (cmd === 'init') {
    const irPath = path.resolve(String(flags.ir || 'capabilities.json'));
    const sessionPath = path.resolve(String(flags.session || '.webgraft/session.json'));
    const portalName = String(flags.name || 'portal');
    const result = await runInitSetup({
      targetDir: flags.dir ? String(flags.dir) : process.cwd(),
      portalName,
      irPath,
      sessionPath,
      cliEntryPath: __filename
    });
    console.log(JSON.stringify(result, null, 2));
    return;
  }

  if (cmd === 'export-config') {
    const irPath = path.resolve(String(flags.ir || 'capabilities.json'));
    const sessionPath = path.resolve(String(flags.session || '.webgraft/session.json'));
    const name = String(flags.name || 'portal');
    console.log(
      JSON.stringify(
        {
          mcpServers: {
            [name]: {
              command: 'node',
              args: [__filename, 'mcp', '--ir', irPath, '--session', sessionPath]
            }
          }
        },
        null,
        2
      )
    );
    return;
  }

  throw new Error(`Unknown command: ${cmd}`);
}

main().catch((err) => {
  console.error(`Error: ${err.message}`);
  process.exit(1);
});
