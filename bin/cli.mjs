#!/usr/bin/env node
import fs from 'node:fs/promises';
import path from 'node:path';
import readline from 'node:readline';
import { fileURLToPath } from 'node:url';
import { analyzeLiveUrl, analyzeLocalDirectory } from '../src/extract/bundle-loader.mjs';
import { findOpenApiInRepo, loadOpenApiSource } from '../src/extract/openapi-loader.mjs';
import { isMutatingSafety, mergeCapabilities } from '../src/ir/schema.mjs';
import { captureSessionViaCdp } from '../src/cdp/browser.mjs';
import { loadSession, saveSession, redactSession } from '../src/runtime/session-store.mjs';
import { executeCapability, verifyReadCapabilities } from '../src/runtime/executor.mjs';
import { decideApprovalTicket, listApprovalTickets } from '../src/runtime/approval.mjs';
import { startApprovalConsoleServer } from '../src/runtime/approval-server.mjs';
import { matchUserIntent } from '../src/runtime/intent-router.mjs';
import { formatTerminalGuide, renderCapabilitiesPlaybook } from '../src/runtime/playbook.mjs';
import { diffCapabilityGraphs } from '../src/runtime/diff.mjs';
import { startStdioMcpServer } from '../src/mcp/server.mjs';
import { runInitSetup } from '../src/init/setup.mjs';
import {
  listRegisteredApps,
  loadRegisteredApp,
  resolveWebGraftHome,
  saveRegisteredApp,
  slugifyAppId
} from '../src/runtime/registry.mjs';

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

function askYesNo(promptText) {
  return new Promise((resolve) => {
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
    rl.question(promptText, (answer) => {
      rl.close();
      resolve(/^y(es)?$/i.test(String(answer || '').trim()));
    });
  });
}

function parsePrefixMappings(raw) {
  const out = {};
  if (!raw || typeof raw !== 'string') return out;
  for (const part of raw.split(',')) {
    const eq = part.indexOf('=');
    if (eq <= 0) continue;
    const k = part.slice(0, eq).trim();
    const v = part.slice(eq + 1).trim();
    if (k && v) out[k] = v;
  }
  return out;
}

function mergeSessions(prevSession, nextSession) {
  if (!prevSession) return nextSession || null;
  if (!nextSession) return prevSession;
  // Freshly observed principal replaces old user identity (prevents role bleed on account switch);
  // preserve previous principal only when an incremental harvest didn't hit the user/home endpoint.
  const effectivePrincipal = nextSession.principal || prevSession.principal || undefined;
  const mergedExtraHeaders = {
    ...(prevSession.extraHeaders || {}),
    ...(nextSession.extraHeaders || {})
  };
  const mergedApiOrigins = [...new Set([...(prevSession.apiOrigins || []), ...(nextSession.apiOrigins || [])])];
  const mergedStorageKeys = [...new Set([...(prevSession.storageTokenKeys || []), ...(nextSession.storageTokenKeys || [])])];
  return {
    ...prevSession,
    ...nextSession,
    cookies: nextSession.cookies?.length ? nextSession.cookies : prevSession.cookies || [],
    csrfToken: nextSession.csrfToken || prevSession.csrfToken || '',
    csrfHeaderName: nextSession.csrfHeaderName || prevSession.csrfHeaderName || 'x-csrf-token',
    bearerToken: nextSession.bearerToken || prevSession.bearerToken || '',
    extraHeaders: Object.keys(mergedExtraHeaders).length > 0 ? mergedExtraHeaders : undefined,
    apiOrigins: mergedApiOrigins.length > 0 ? mergedApiOrigins : undefined,
    storageTokenKeys: mergedStorageKeys.length > 0 ? mergedStorageKeys : undefined,
    principal: effectivePrincipal,
    updatedAt: nextSession.updatedAt || new Date().toISOString()
  };
}

function resolveIrAndSessionPaths(flags, homeDir) {
  if (flags.app) {
    const appId = slugifyAppId(String(flags.app));
    const appDir = path.join(homeDir, 'apps', appId);
    return {
      irPath: path.resolve(String(flags.ir || path.join(appDir, 'capabilities.json'))),
      sessionPath: path.resolve(String(flags.session || path.join(appDir, 'session.json')))
    };
  }
  return {
    irPath: path.resolve(String(flags.ir || 'capabilities.json')),
    sessionPath: path.resolve(String(flags.session || '.webgraft/session.json'))
  };
}

function mergeCapturedIntoAnalysis(analyzed, captured) {
  if (!captured) return;
  analyzed.allCandidates.push(...(captured.runtimeCandidates || []));
  analyzed.allCandidates.push(...(captured.runtimeScriptCandidates || []));
  if (captured.runtimeScriptUnresolved?.length) {
    analyzed.meta.unresolved = [...(analyzed.meta.unresolved || []), ...captured.runtimeScriptUnresolved];
  }
  if (captured.runtimeScriptPrefixHints?.length) {
    analyzed.meta.prefixHints = [...(analyzed.meta.prefixHints || []), ...captured.runtimeScriptPrefixHints];
  }
  if (captured.runtimeScriptBaseUrls?.length) {
    analyzed.meta.apiBaseUrls = [...new Set([...(analyzed.meta.apiBaseUrls || []), ...captured.runtimeScriptBaseUrls])];
  }
}

function usage() {
  console.log(`webgraft (v0.5.1) — Zero-UI Pure-HTTP Bridge & Quality Gate for Any Web App inside Your AI Agent

Usage:
  webgraft mcp [--strict-tickets] [--trust-host-prompt] [--home ~/.webgraft] [--ir capabilities.json]
  webgraft init [--dir .] [--strict-tickets]
  webgraft apps [--home ~/.webgraft]
  webgraft connect <url-or-dist-dir> [--name portal] [--extra-url <url1,url2>] [--repo <src-dir>] [--openapi <file>] [--headed | --attach 9222] [--wait-ms 12000] [--prefix k=v] [--verify]
  webgraft harvest <appId-or-url> [--attach 9222 | --headed] [--wait-ms 20000] [--prefix k=v] [--extra-url <url>] [--verify]
  webgraft compile <url-or-dist-dir> [--extra-url <url1,url2>] [--repo <src-dir>] [--openapi <file>] [--headed | --attach 9222] [--verify] [--out capabilities.json] [--json]
  webgraft ask "<natural language goal>" [--app <appId> | --ir capabilities.json] [--execute] [--session .webgraft/session.json] [--json]
  webgraft verify [--app <appId> | --ir capabilities.json] [--session .webgraft/session.json] [--limit 25]
  webgraft approvals [--pending]
  webgraft approve <ticketId>
  webgraft deny <ticketId>
  webgraft approve-ui [--port 4179]
  webgraft analyze <url-or-dist-dir> [--extra-url <url1,url2>] [--repo <src-dir>] [--openapi <file-or-url>] [--out capabilities.json] [--max-chunks 100] [--allow-cross-origin]
  webgraft capture <url> [--headed] [--attach 9222] [--wait-ms 5000] [--ir capabilities.json] [--session .webgraft/session.json]
  webgraft diff <old-ir.json> <new-ir.json>
  webgraft list [--app <appId> | --ir capabilities.json] [--filter <keyword>]
  webgraft run <capabilityId> [--app <appId> | --ir capabilities.json] [--session .webgraft/session.json] [--args '{"k":"v"}'] [--os-dialog | --confirm | --ticket <id>] [--reason "..."] [--mode page-fetch]`);
}

async function runAnalyzePipeline(target, flags) {
  const isUrl = /^https?:\/\//i.test(target);
  const maxChunks = flags['max-chunks'] ? Number(flags['max-chunks']) : 100;
  const allowCrossOrigin = Boolean(flags['allow-cross-origin']);
  const bundleRes = isUrl
    ? await analyzeLiveUrl(target, { maxChunks, allowCrossOrigin })
    : await analyzeLocalDirectory(target, { evidenceTag: 'bundle' });

  const allCandidates = [...bundleRes.capabilities];
  const allUnresolved = [...(bundleRes.unresolved || [])];
  const allPrefixHints = [...(bundleRes.prefixHints || [])];
  const apiBaseUrls = new Set(bundleRes.baseUrls || []);
  const staticAuthHeaders = new Set(bundleRes.staticAuthHints?.detectedHeaders || []);
  const staticTokenKeys = new Set(bundleRes.staticAuthHints?.detectedTokenKeys || []);
  let usesCredentials = Boolean(bundleRes.staticAuthHints?.usesCredentials);
  let totalChunks = bundleRes.chunkCount || 0;
  let repoPath;

  const extraUrlsRaw = flags['extra-url'] ? String(flags['extra-url']) : '';
  const extraUrls = extraUrlsRaw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  for (const extraTarget of extraUrls) {
    const extraIsUrl = /^https?:\/\//i.test(extraTarget);
    const extraRes = extraIsUrl
      ? await analyzeLiveUrl(extraTarget, { maxChunks, allowCrossOrigin: true })
      : await analyzeLocalDirectory(extraTarget, { evidenceTag: 'bundle' });
    const extraOrigin = extraIsUrl ? extraRes.baseUrl : '';
    for (const c of extraRes.capabilities || []) {
      allCandidates.push(
        extraOrigin && extraOrigin !== bundleRes.baseUrl && !c.origin ? { ...c, origin: extraOrigin } : c
      );
    }
    allUnresolved.push(...(extraRes.unresolved || []));
    allPrefixHints.push(...(extraRes.prefixHints || []));
    for (const b of extraRes.baseUrls || []) apiBaseUrls.add(b);
    if (extraOrigin && extraOrigin !== bundleRes.baseUrl) apiBaseUrls.add(extraOrigin);
    for (const h of extraRes.staticAuthHints?.detectedHeaders || []) staticAuthHeaders.add(h);
    for (const k of extraRes.staticAuthHints?.detectedTokenKeys || []) staticTokenKeys.add(k);
    if (extraRes.staticAuthHints?.usesCredentials) usesCredentials = true;
    totalChunks += extraRes.chunkCount || 0;
  }

  if (flags.repo) {
    repoPath = path.resolve(String(flags.repo));
    const repoRes = await analyzeLocalDirectory(repoPath, { evidenceTag: 'repo' });
    allCandidates.push(...repoRes.capabilities);
    allUnresolved.push(...(repoRes.unresolved || []));
    allPrefixHints.push(...(repoRes.prefixHints || []));
    for (const b of repoRes.baseUrls || []) apiBaseUrls.add(b);
    for (const h of repoRes.staticAuthHints?.detectedHeaders || []) staticAuthHeaders.add(h);
    for (const k of repoRes.staticAuthHints?.detectedTokenKeys || []) staticTokenKeys.add(k);
    if (repoRes.staticAuthHints?.usesCredentials) usesCredentials = true;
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
      unresolved: allUnresolved,
      prefixHints: allPrefixHints,
      staticAuthHints: {
        detectedHeaders: [...staticAuthHeaders],
        usesCredentials,
        detectedTokenKeys: [...staticTokenKeys]
      },
      bundleHash: bundleRes.bundleHash,
      chunkCount: totalChunks,
      resolvedPrefixes: Object.keys(parsePrefixMappings(flags.prefix)).length > 0 ? parsePrefixMappings(flags.prefix) : undefined,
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
  const homeDir = resolveWebGraftHome(flags.home ? String(flags.home) : '');
  const approvalStoreDir = path.resolve(String(flags['approvals-dir'] || path.join(homeDir, 'approvals')));

  if (cmd === 'apps') {
    const apps = await listRegisteredApps({ homeDir });
    console.log(
      JSON.stringify(
        {
          homeDir,
          total: apps.length,
          apps: apps.map((a) => ({
            appId: a.meta.appId,
            name: a.meta.name,
            baseUrl: a.meta.baseUrl,
            stats: a.ir.stats,
            hasSession: Boolean(a.session?.cookies?.length || a.session?.bearerToken),
            updatedAt: a.meta.updatedAt
          }))
        },
        null,
        2
      )
    );
    return;
  }

  if (cmd === 'connect') {
    const target = positional[0];
    if (!target) throw new Error('connect requires <url-or-dist-dir>');
    const t0 = performance.now();
    const appId = slugifyAppId(flags.name ? String(flags.name) : target);
    const existingApp = flags.fresh ? null : await loadRegisteredApp({ homeDir, appId });
    const analyzed = await runAnalyzePipeline(target, flags);
    if (existingApp?.ir?.capabilities?.length) {
      for (const prevCap of existingApp.ir.capabilities) {
        if ((prevCap.evidence || []).includes('runtime') || prevCap.resolvedFromUnresolved) {
          analyzed.allCandidates.push({ ...prevCap, url: prevCap.pathTemplate });
        }
      }
      if (existingApp.ir.unresolved?.length) {
        analyzed.meta.unresolved = [...(analyzed.meta.unresolved || []), ...existingApp.ir.unresolved];
      }
      if (existingApp.ir.target?.resolvedPrefixes) {
        analyzed.meta.resolvedPrefixes = {
          ...existingApp.ir.target.resolvedPrefixes,
          ...(analyzed.meta.resolvedPrefixes || {})
        };
      }
    }
    let session = existingApp?.session || null;
    let capturedMeta = null;
    if (analyzed.isUrl && (flags.headed || flags.attach)) {
      const captured = await captureSessionViaCdp(target, {
        headed: Boolean(flags.headed),
        autoDetectAuth: Boolean(flags.headed),
        attachPort: flags.attach ? Number(flags.attach) : undefined,
        waitMs: flags['wait-ms'] ? Number(flags['wait-ms']) : undefined,
        allowCrossOrigin: Boolean(flags['allow-cross-origin']),
        apiBaseUrls: analyzed.meta.apiBaseUrls,
        tokenKeys: analyzed.meta.staticAuthHints?.detectedTokenKeys,
        staticAuthHeaders: analyzed.meta.staticAuthHints?.detectedHeaders
      });
      session = mergeSessions(existingApp?.session, captured.session);
      mergeCapturedIntoAnalysis(analyzed, captured);
      capturedMeta = {
        trafficCount: captured.trafficCount,
        runtimeScriptCount: captured.runtimeScriptCount,
        runtimeScriptEndpoints: (captured.runtimeScriptCandidates || []).length,
        runtimeScriptStats: captured.runtimeScriptStats || undefined,
        browserLevel: captured.browserLevel,
        reconnected: captured.reconnected || undefined
      };
    }
    const ir = mergeCapabilities(analyzed.allCandidates, { ...analyzed.meta, session });
    if (existingApp?.ir?.personalProfile && !ir.personalProfile) {
      ir.personalProfile = existingApp.ir.personalProfile;
    }
    let verifyReport = null;
    if (flags.verify !== false && analyzed.isUrl) {
      verifyReport = await verifyReadCapabilities({ ir, session });
    }
    const saved = await saveRegisteredApp({
      homeDir,
      appId,
      name: flags.name ? String(flags.name) : appId,
      ir,
      session
    });
    console.log(
      JSON.stringify(
        {
          ok: true,
          appId: saved.meta.appId,
          homeDir,
          elapsedMs: Math.round(performance.now() - t0),
          capture: capturedMeta || undefined,
          stats: ir.stats,
          readiness: verifyReport?.readinessSummary || undefined,
          session: redactSession(session)
        },
        null,
        2
      )
    );
    return;
  }

  if (cmd === 'harvest') {
    const targetOrAppId = positional[0];
    if (!targetOrAppId) throw new Error('harvest requires <appId-or-url>');
    const t0 = performance.now();
    const isDirectUrl = /^https?:\/\//i.test(targetOrAppId);
    const appId = slugifyAppId(flags.name ? String(flags.name) : targetOrAppId);
    const existingApp = await loadRegisteredApp({ homeDir, appId });
    const targetUrl = isDirectUrl ? targetOrAppId : existingApp?.meta?.baseUrl || existingApp?.ir?.target?.baseUrl || '';
    if (!targetUrl) {
      throw new Error(`App "${targetOrAppId}" not found in ${homeDir}/apps/. Pass a portal URL or run webgraft connect first.`);
    }

    const beforeTotal = existingApp?.ir?.capabilities?.length || 0;
    const beforeRuntime = existingApp?.ir?.stats?.withRuntimeEvidence || 0;
    const beforeUnresolved = existingApp?.ir?.unresolved?.length || 0;

    const allCandidates = (existingApp?.ir?.capabilities || []).map((c) => ({ ...c, url: c.pathTemplate }));
    const meta = {
      ...(existingApp?.ir?.target || {}),
      baseUrl: targetUrl,
      unresolved: [...(existingApp?.ir?.unresolved || [])],
      prefixHints: [...(existingApp?.ir?.target?.prefixHints || [])],
      resolvedPrefixes: {
        ...(existingApp?.ir?.target?.resolvedPrefixes || {}),
        ...parsePrefixMappings(flags.prefix)
      }
    };

    if (!existingApp || flags['extra-url']) {
      const extraPipe = await runAnalyzePipeline(targetUrl, { ...flags, 'max-chunks': flags['max-chunks'] || 100 });
      allCandidates.push(...extraPipe.allCandidates);
      meta.unresolved.push(...(extraPipe.meta.unresolved || []));
      meta.prefixHints.push(...(extraPipe.meta.prefixHints || []));
      meta.apiBaseUrls = [...new Set([...(meta.apiBaseUrls || []), ...(extraPipe.meta.apiBaseUrls || [])])];
      if (!meta.bundleHash) meta.bundleHash = extraPipe.meta.bundleHash;
      if (!meta.chunkCount) meta.chunkCount = extraPipe.meta.chunkCount;
    }

    const cleanTokenKeys = [
      ...new Set([
        ...(existingApp?.ir?.target?.authHints?.detectedTokenKeys || []),
        ...(existingApp?.session?.storageTokenKeys || []).map((k) => String(k).replace(/^(localStorage|sessionStorage):/i, ''))
      ])
    ].filter(Boolean);

    const analyzed = { allCandidates, meta };
    const seenLive = new Set();
    const captured = await captureSessionViaCdp(targetUrl, {
      headed: Boolean(flags.headed),
      attachPort: flags.attach ? Number(flags.attach) : flags.headed ? undefined : 9222,
      interactiveWait: !flags['wait-ms'],
      waitMs: flags['wait-ms'] ? Number(flags['wait-ms']) : undefined,
      allowCrossOrigin: Boolean(flags['allow-cross-origin']),
      apiBaseUrls: meta.apiBaseUrls || [],
      tokenKeys: cleanTokenKeys,
      onTrafficEvent: (ev) => {
        if (ev.kind === 'api') {
          const sig = `${ev.method} ${ev.pathname}`;
          if (!seenLive.has(sig)) {
            seenLive.add(sig);
            process.stderr.write(`[harvest] +${ev.method} ${ev.pathname} (${ev.status || '?'})\n`);
          }
        } else if (ev.kind === 'script') {
          process.stderr.write(`[harvest] +script ${ev.pathname} -> ${ev.extracted} APIs (${ev.unresolved} unresolved)\n`);
        } else if (ev.kind === 'lowcode-schema') {
          process.stderr.write(`[harvest] +lowcode-schema ${ev.pathname} -> ${ev.extracted} APIs (${ev.unresolved} unresolved)\n`);
        }
      }
    });

    mergeCapturedIntoAnalysis(analyzed, captured);
    const mergedSession = mergeSessions(existingApp?.session, captured.session);
    const ir = mergeCapabilities(analyzed.allCandidates, { ...analyzed.meta, session: mergedSession });
    if (existingApp?.ir?.personalProfile && !ir.personalProfile) {
      ir.personalProfile = existingApp.ir.personalProfile;
    }

    let verifyReport = null;
    if (flags.verify) {
      verifyReport = await verifyReadCapabilities({ ir, session: mergedSession });
    }

    const saved = await saveRegisteredApp({
      homeDir,
      appId,
      name: existingApp?.meta?.name || (flags.name ? String(flags.name) : appId),
      ir,
      session: mergedSession
    });

    console.log(
      JSON.stringify(
        {
          ok: true,
          appId: saved.meta.appId,
          elapsedMs: Math.round(performance.now() - t0),
          browserLevel: captured.browserLevel,
          reconnected: captured.reconnected || undefined,
          delta: {
            capabilitiesBefore: beforeTotal,
            capabilitiesAfter: ir.stats.total,
            addedCapabilities: Math.max(0, ir.stats.total - beforeTotal),
            runtimeEvidenceBefore: beforeRuntime,
            runtimeEvidenceAfter: ir.stats.withRuntimeEvidence,
            unresolvedBefore: beforeUnresolved,
            unresolvedAfter: ir.stats.unresolved,
            resolvedFromUnresolved: ir.stats.resolvedFromUnresolved
          },
          harvested: {
            trafficCount: captured.trafficCount,
            runtimeScriptCount: captured.runtimeScriptCount,
            runtimeScriptEndpoints: (captured.runtimeScriptCandidates || []).length,
            runtimeScriptStats: captured.runtimeScriptStats || undefined
          },
          stats: ir.stats,
          readiness: verifyReport?.readinessSummary || undefined,
          session: redactSession(mergedSession)
        },
        null,
        2
      )
    );
    return;
  }

  if (cmd === 'compile') {
    const target = positional[0];
    if (!target) throw new Error('compile requires <url-or-dist-dir>');
    const t0 = performance.now();
    const outPath = path.resolve(String(flags.out || 'capabilities.json'));
    const playbookPath = path.resolve(path.dirname(outPath), String(flags.playbook || 'CAPABILITIES.md'));
    const sessionPath = path.resolve(String(flags.session || '.webgraft/session.json'));
    const portalName = String(flags.name || 'portal');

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
      mergeCapturedIntoAnalysis(analyzed, captured);
      capturedSummary = {
        trafficCaptured: captured.trafficCount,
        session: redactSession(session)
      };
    }

    const ir = mergeCapabilities(analyzed.allCandidates, { ...analyzed.meta, session });
    let verifyReport = null;
    if (flags.verify && analyzed.isUrl) {
      verifyReport = await verifyReadCapabilities({
        ir,
        session,
        limit: flags.limit ? Number(flags.limit) : 25
      });
    }

    await fs.writeFile(outPath, JSON.stringify(ir, null, 2), 'utf8');
    await fs.writeFile(playbookPath, renderCapabilitiesPlaybook(ir, { portalName }), 'utf8');
    const elapsedMs = Math.round(performance.now() - t0);

    if (process.stdout.isTTY && !flags.json) {
      console.log(formatTerminalGuide(ir, { outPath, playbookPath, elapsedMs }));
      if (verifyReport) {
        console.log(`\nReadiness verification: ${JSON.stringify(verifyReport.readinessSummary)}`);
      }
    } else {
      console.log(
        JSON.stringify(
          {
            ok: true,
            out: outPath,
            playbook: playbookPath,
            elapsedMs,
            chunksAnalyzed: analyzed.bundleRes.chunkCount,
            apiBaseUrls: ir.target.apiBaseUrls,
            authHints: ir.target.authHints,
            stats: ir.stats,
            unresolved: ir.unresolved,
            capture: capturedSummary || undefined,
            verify: verifyReport || undefined
          },
          null,
          2
        )
      );
    }
    return;
  }

  if (cmd === 'ask') {
    const query = positional.join(' ').trim();
    if (!query) throw new Error('ask requires a natural language request, e.g. webgraft ask "list pending orders"');
    const { irPath, sessionPath } = resolveIrAndSessionPaths(flags, homeDir);
    const ir = JSON.parse(await fs.readFile(irPath, 'utf8'));
    const match = matchUserIntent(ir, query, { limit: 5 });

    if (!flags.execute || !match.recommended || match.feasibility?.verdict === 'AMBIGUOUS_WRITE_INTENT' || match.feasibility?.verdict === 'AMBIGUOUS_INTENT') {
      console.log(JSON.stringify(match, null, 2));
      if (flags.execute && !match.recommended) process.exitCode = 1;
      return;
    }

    const rec = match.recommended;
    if (rec.missingRequired.length > 0) {
      console.log(
        JSON.stringify(
          {
            ok: false,
            error: 'MISSING_REQUIRED_PARAMS',
            match,
            message: `Matched "${rec.capabilityId}", but missing required parameter(s): ${rec.missingRequired.join(', ')}`
          },
          null,
          2
        )
      );
      process.exitCode = 1;
      return;
    }

    const session = await loadSession(sessionPath);
    if (isMutatingSafety(rec.safety)) {
      // Create a ticket first so every sensitive action has a human-visible preview + approval record
      const gate = await executeCapability({
        ir,
        capabilityId: rec.capabilityId,
        args: rec.suggestedArgs,
        session,
        approvalMode: 'ticket',
        approvalStoreDir,
        reason: `Natural language request: ${query}`,
        auditLogPath: path.resolve('.webgraft/audit.jsonl')
      });
      if (process.stdin.isTTY && process.stdout.isTTY && !flags.json && gate.ticketId) {
        console.log(`\n[${rec.safety}] ${rec.capabilityId}`);
        console.log(`Endpoint: ${gate.preview.method} ${gate.preview.url}`);
        console.log(`Args:     ${JSON.stringify(rec.suggestedArgs)}`);
        const yes = await askYesNo(`Approve and execute ticket ${gate.ticketId}? [y/N] `);
        if (yes) {
          await decideApprovalTicket({ storeDir: approvalStoreDir, ticketId: gate.ticketId, decision: 'APPROVED', decidedBy: 'human-ask-tty' });
          const execRes = await executeCapability({
            ir,
            capabilityId: rec.capabilityId,
            args: rec.suggestedArgs,
            session,
            approvalMode: 'ticket',
            approvalTicketId: gate.ticketId,
            approvalStoreDir,
            auditLogPath: path.resolve('.webgraft/audit.jsonl'),
            onPersistIr: async (updated) => fs.writeFile(irPath, JSON.stringify(updated, null, 2))
          });
          console.log(JSON.stringify({ match: rec, execution: execRes }, null, 2));
          process.exitCode = execRes.ok ? 0 : 1;
          return;
        }
        await decideApprovalTicket({ storeDir: approvalStoreDir, ticketId: gate.ticketId, decision: 'DENIED', decidedBy: 'human-ask-tty' });
        console.log(JSON.stringify({ ok: false, status: 'DENIED_BY_USER', ticketId: gate.ticketId }, null, 2));
        process.exitCode = 1;
        return;
      }
      console.log(JSON.stringify({ match: rec, execution: gate }, null, 2));
      process.exitCode = 1;
      return;
    }

    const execRes = await executeCapability({
      ir,
      capabilityId: rec.capabilityId,
      args: rec.suggestedArgs,
      session,
      auditLogPath: path.resolve('.webgraft/audit.jsonl'),
      onPersistIr: async (updated) => fs.writeFile(irPath, JSON.stringify(updated, null, 2))
    });
    console.log(JSON.stringify({ match: rec, execution: execRes }, null, 2));
    process.exitCode = execRes.ok ? 0 : 1;
    return;
  }

  if (cmd === 'approvals') {
    const tickets = await listApprovalTickets(approvalStoreDir, { onlyPending: Boolean(flags.pending) });
    console.log(JSON.stringify({ count: tickets.length, tickets }, null, 2));
    return;
  }

  if (cmd === 'approve' || cmd === 'deny') {
    const ticketId = positional[0];
    if (!ticketId) throw new Error(`${cmd} requires <ticketId>`);
    const res = await decideApprovalTicket({
      storeDir: approvalStoreDir,
      ticketId,
      decision: cmd === 'approve' ? 'APPROVED' : 'DENIED',
      decidedBy: 'human-cli'
    });
    console.log(JSON.stringify(res, null, 2));
    process.exitCode = res.ok ? 0 : 1;
    return;
  }

  if (cmd === 'approve-ui') {
    const port = flags.port ? Number(flags.port) : 4179;
    const srv = await startApprovalConsoleServer({ storeDir: approvalStoreDir, port });
    console.log(`WebGraft Human Approval Console running at: ${srv.url}`);
    console.log('Press Ctrl+C to stop.');
    return;
  }

  if (cmd === 'analyze') {
    const target = positional[0];
    if (!target) throw new Error('analyze requires <url-or-dist-dir>');
    const t0 = performance.now();
    const analyzed = await runAnalyzePipeline(target, flags);
    const ir = mergeCapabilities(analyzed.allCandidates, {
      ...analyzed.meta,
      session: null,
      authReason:
        'Cold static analysis (`webgraft analyze`) does not capture browser authentication. This does NOT imply the target has no auth.'
    });

    const outPath = path.resolve(String(flags.out || 'capabilities.json'));
    const playbookPath = path.resolve(path.dirname(outPath), String(flags.playbook || 'CAPABILITIES.md'));
    await fs.writeFile(outPath, JSON.stringify(ir, null, 2), 'utf8');
    await fs.writeFile(playbookPath, renderCapabilitiesPlaybook(ir, { portalName: String(flags.name || 'portal') }), 'utf8');
    const ms = Math.round(performance.now() - t0);
    console.log(
      JSON.stringify(
        {
          ok: true,
          out: outPath,
          playbook: playbookPath,
          elapsedMs: ms,
          chunksAnalyzed: analyzed.bundleRes.chunkCount,
          apiBaseUrls: ir.target.apiBaseUrls,
          authHints: ir.target.authHints,
          stats: ir.stats,
          capabilities: ir.capabilities.map((c) => ({
            id: c.id,
            method: c.method,
            path: c.pathTemplate,
            operation: c.operationName,
            safety: c.safety,
            safetyConflict: c.safetyConflict || undefined,
            safetyEvidence: c.safetyEvidence,
            confidence: c.confidence,
            confidenceEvidence: c.confidenceEvidence,
            schemaCompleteness: c.schemaCompleteness,
            evidence: c.evidence
          })),
          unresolved: ir.unresolved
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
    let existingUnresolved = [];
    let meta = { baseUrl: new URL(url).origin };
    try {
      const existingIr = JSON.parse(await fs.readFile(irPath, 'utf8'));
      meta = { ...meta, ...existingIr.target };
      existingCandidates = (existingIr.capabilities || []).map((c) => ({ ...c, url: c.pathTemplate }));
      existingUnresolved = existingIr.unresolved || [];
    } catch {
      // fresh IR
    }

    const merged = mergeCapabilities(
      [...existingCandidates, ...captured.runtimeCandidates, ...(captured.runtimeScriptCandidates || [])],
      {
        ...meta,
        unresolved: [...existingUnresolved, ...(captured.runtimeScriptUnresolved || [])],
        prefixHints: [...(meta.prefixHints || []), ...(captured.runtimeScriptPrefixHints || [])],
        apiBaseUrls: [...new Set([...(meta.apiBaseUrls || []), ...(captured.runtimeScriptBaseUrls || [])])],
        session: captured.session
      }
    );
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
    const { irPath, sessionPath } = resolveIrAndSessionPaths(flags, homeDir);
    const playbookPath = path.resolve(path.dirname(irPath), String(flags.playbook || 'CAPABILITIES.md'));
    const ir = JSON.parse(await fs.readFile(irPath, 'utf8'));
    const session = await loadSession(sessionPath);
    const report = await verifyReadCapabilities({
      ir,
      session,
      limit: flags.limit ? Number(flags.limit) : 25
    });
    await fs.writeFile(irPath, JSON.stringify(ir, null, 2), 'utf8');
    await fs.writeFile(playbookPath, renderCapabilitiesPlaybook(ir, { portalName: String(flags.name || 'portal') }), 'utf8');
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
    const { irPath } = resolveIrAndSessionPaths(flags, homeDir);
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
    const { irPath, sessionPath } = resolveIrAndSessionPaths(flags, homeDir);
    const ir = JSON.parse(await fs.readFile(irPath, 'utf8'));
    const session = await loadSession(sessionPath);
    const args = flags.args ? JSON.parse(String(flags.args)) : {};

    if (flags.mode) {
      const cap = ir.capabilities.find((c) => c.id === capabilityId);
      if (cap) cap.mode = String(flags.mode);
    }

    const useTicketMode = Boolean(flags.ticket);
    const useOsDialog = Boolean(flags['os-dialog'] || flags['native-approval']);
    const result = await executeCapability({
      ir,
      appName: String(flags.app || flags.name || 'portal'),
      capabilityId,
      args,
      session,
      confirm: Boolean(flags.confirm),
      approvalMode: useOsDialog ? 'os-dialog' : useTicketMode ? 'ticket' : 'confirm',
      approvalTicketId: useTicketMode ? String(flags.ticket) : '',
      reason: flags.reason ? String(flags.reason) : '',
      approvalStoreDir,
      auditLogPath: path.resolve(flags.app ? path.join(homeDir, 'audit.jsonl') : '.webgraft/audit.jsonl'),
      onPersistIr: async (updated) => fs.writeFile(irPath, JSON.stringify(updated, null, 2))
    });
    console.log(JSON.stringify(result, null, 2));
    process.exitCode = result.ok ? 0 : 1;
    return;
  }

  if (cmd === 'mcp') {
    const irPath = flags.ir ? path.resolve(String(flags.ir)) : null;
    const sessionPath = flags.session ? path.resolve(String(flags.session)) : null;
    await startStdioMcpServer({
      homeDir,
      irPath,
      sessionPath,
      approvalStoreDir,
      portalName: String(flags.name || 'portal'),
      strictTickets: Boolean(flags['strict-tickets'] || process.env.WEBGRAFT_STRICT_TICKETS === '1'),
      trustHostPrompt: Boolean(flags['trust-host-prompt'] || process.env.WEBGRAFT_TRUST_HOST_PROMPT === '1'),
      auditLogPath: path.join(homeDir, 'audit.jsonl')
    });
    return;
  }

  if (cmd === 'init') {
    const portalName = String(flags.name || 'webgraft');
    const result = await runInitSetup({
      targetDir: flags.dir ? String(flags.dir) : process.cwd(),
      portalName,
      strictTickets: Boolean(flags['strict-tickets']),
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
