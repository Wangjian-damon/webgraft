#!/usr/bin/env node
import fs from 'node:fs/promises';
import path from 'node:path';
import readline from 'node:readline';
import { fileURLToPath } from 'node:url';
import { extractSessionSecretValues, isMutatingSafety, mergeCapabilities, validateIrContract } from '../src/ir/schema.mjs';
import { captureSessionViaCdp } from '../src/cdp/browser.mjs';
import { runDoctorChecks } from '../src/runtime/doctor.mjs';
import { runStandaloneDemo } from '../src/runtime/demo.mjs';
import { loadSession, mergeSessions, saveSession, redactSession } from '../src/runtime/session-store.mjs';
import { executeCapability, verifyReadCapabilities } from '../src/runtime/executor.mjs';
import { executeWorkflow } from '../src/runtime/workflow-runner.mjs';
import { decideApprovalTicket, listApprovalTickets } from '../src/runtime/approval.mjs';
import { startApprovalConsoleServer } from '../src/runtime/approval-server.mjs';
import { matchUserIntent } from '../src/runtime/intent-router.mjs';
import { formatTerminalGuide, renderCapabilitiesPlaybook } from '../src/runtime/playbook.mjs';
import { applyPersonalScopeToIr } from '../src/runtime/capability-graph.mjs';
import { diffCapabilityGraphs } from '../src/runtime/diff.mjs';
import { startStdioMcpServer } from '../src/mcp/server.mjs';
import { runInitSetup } from '../src/init/setup.mjs';
import { listRegisteredApps, resolveWebGraftHome, slugifyAppId } from '../src/runtime/registry.mjs';
import {
  computeOptionalDiff,
  extractStaticHeadersFromAuthHints,
  mergeCapturedIntoAnalysis,
  runAnalyzeWorkflow,
  runConnectWorkflow,
  runHarvestWorkflow,
  runStaticAnalysisPipeline
} from '../src/core/workflows.mjs';
const __filename = fileURLToPath(import.meta.url);

const BOOLEAN_FLAGS = new Set([
  'verify',
  'no-verify',
  'headed',
  'capture',
  'fresh',
  'page-level',
  'allow-cross-origin',
  'execute',
  'json',
  'strict',
  'pending',
  'confirm',
  'os-dialog',
  'native-approval',
  'strict-tickets',
  'trust-host-prompt',
  'interactive-reauth'
]);
const OPTIONAL_NUMBER_FLAGS = new Set(['attach']);
const REPEATABLE_CSV_FLAGS = new Set(['prefix', 'extra-url']);

function parseFlags(argv) {
  const positional = [];
  /** @type {Record<string, any>} */
  const flags = {};
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg.startsWith('--')) {
      const raw = arg.slice(2);
      const eq = raw.indexOf('=');
      if (eq > 0) {
        const key = raw.slice(0, eq);
        const val = raw.slice(eq + 1);
        if (REPEATABLE_CSV_FLAGS.has(key) && typeof flags[key] === 'string') {
          flags[key] = `${flags[key]},${val}`;
        } else {
          flags[key] = val === 'true' ? true : val === 'false' ? false : val;
        }
        continue;
      }
      const key = raw;
      if (BOOLEAN_FLAGS.has(key)) {
        flags[key] = true;
        continue;
      }
      const next = argv[i + 1];
      if (OPTIONAL_NUMBER_FLAGS.has(key)) {
        if (next && /^(?:\d+|auto)$/i.test(next)) {
          flags[key] = next;
          i += 1;
        } else {
          flags[key] = true;
        }
        continue;
      }
      if (!next || next.startsWith('--')) {
        flags[key] = true;
      } else {
        if (REPEATABLE_CSV_FLAGS.has(key) && typeof flags[key] === 'string') {
          flags[key] = `${flags[key]},${next}`;
        } else {
          flags[key] = next;
        }
        i += 1;
      }
    } else {
      positional.push(arg);
    }
  }
  return { positional, flags };
}

function usageError(message) {
  /** @type {Error & { exitCode?: number }} */
  const err = new Error(message);
  err.exitCode = 2;
  return err;
}

/**
 * @param {any} val
 * @param {number | 'auto'} [fallback]
 * @returns {number | 'auto' | undefined}
 */
function resolveAttachPort(val, fallback = 9222) {
  if (!val) return undefined;
  if (val === true) return fallback;
  if (typeof val === 'string' && val.trim().toLowerCase() === 'auto') return 'auto';
  const n = Number(val);
  if (Number.isInteger(n) && n > 0 && n < 65536) return n;
  throw usageError(`Invalid --attach value ${JSON.stringify(val)}: expected a port number (1-65535) or "auto"`);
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

function stringFlag(val) {
  return typeof val === 'string' ? val : '';
}

function requiredStringFlag(val, flagName) {
  if (val === undefined || val === false) return '';
  if (typeof val !== 'string' || !val.trim()) {
    throw usageError(`${flagName} requires a non-empty value`);
  }
  return val.trim();
}

function parseJsonObjectFlag(raw, flagName = '--args') {
  if (raw === undefined || raw === false || raw === '') return {};
  if (typeof raw !== 'string') {
    throw new Error(`${flagName} requires a JSON object string (e.g. --args '{"k":"v"}')`);
  }
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new Error(`${flagName} contains invalid JSON: ${err.message}`);
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`${flagName} must be a non-null JSON object`);
  }
  return parsed;
}

function resolveAuditLogPath(flags, homeDir) {
  return path.resolve(flags.app || flags.home ? path.join(homeDir, 'audit.jsonl') : '.webgraft/audit.jsonl');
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

function usage() {
  console.log(`webgraft (v0.8.0) — Zero-UI Pure-HTTP Bridge, Capability Portrait & Discovery Compiler for Any Web App

Usage:
  webgraft demo [--json]
  webgraft mcp [--strict-tickets] [--trust-host-prompt] [--interactive-reauth] [--home ~/.webgraft] [--ir capabilities.json]
  webgraft init [--dir .] [--strict-tickets]
  webgraft doctor [--home ~/.webgraft] [--attach [9222|auto]] [--browser-url <http://host:port>] [--site profile.json] [--url <url>] [--app <appId>] [--json]
  webgraft apps [--home ~/.webgraft]
  webgraft connect [<url-or-dist-dir>] [--site profile.json] [--name portal] [--home ~/.webgraft] [--fresh] [--extra-url <url1,url2>] [--repo <src-dir>] [--openapi <file>] [--headed | --attach [9222|auto] | --browser-url <url>] [--page-level] [--wait-ms 12000] [--prefix k=v] [--check-permissions <file>] [--diff <prev.json>] [--verify | --no-verify]
  webgraft harvest <appId-or-url> [--name portal] [--home ~/.webgraft] [--attach [9222|auto] | --browser-url <url> | --headed] [--page-level] [--navigate <url>] [--wait-ms 20000] [--prefix k=v] [--extra-url <url>] [--check-permissions <file>] [--diff <prev.json>] [--verify]
  webgraft record <appId-or-url> [--name portal] [--home ~/.webgraft] [--attach [9222|auto] | --browser-url <url> | --headed] [--page-level] [--navigate <url>] [--wait-ms 25000] --goal "<business goal>" [--workflow-id <id>] [--report <path>] [--allow-cross-origin]
  webgraft import har <file.har> [--app <appId> | --name <appId>] [--home ~/.webgraft] [--base-url <url>] [--goal "<business goal>"] [--workflow-id <id>] [--prefix k=v] [--out capabilities.json] [--check-permissions <file>] [--diff <prev.json>] [--verify]
  webgraft workflows [--app <appId> | --ir capabilities.json]
  webgraft run-workflow <workflowId> [--app <appId> | --ir capabilities.json] [--session .webgraft/session.json] [--args '{"k":"v"}'] [--os-dialog | --ticket <id>] [--reason "..."]
  webgraft compile [<url-or-dist-dir>] [--site profile.json] [--extra-url <url1,url2>] [--repo <src-dir>] [--openapi <file>] [--headed | --attach [9222|auto] | --browser-url <url>] [--prefix k=v] [--check-permissions <file>] [--diff <prev.json>] [--verify] [--out capabilities.json] [--json]
  webgraft ask "<natural language goal>" [--app <appId> | --ir capabilities.json] [--execute] [--session .webgraft/session.json] [--json]
  webgraft verify [--app <appId> | --ir capabilities.json] [--session .webgraft/session.json] [--limit 25]
  webgraft approvals [--pending]
  webgraft approve <ticketId>
  webgraft deny <ticketId>
  webgraft approve-ui [--port 4179]
  webgraft analyze [<url-or-dist-dir>] [--site profile.json] [--extra-url <url1,url2>] [--repo <src-dir>] [--openapi <file-or-url>] [--prefix k=v] [--check-permissions <file>] [--diff <prev.json>] [--out capabilities.json] [--max-chunks 100] [--allow-cross-origin]
  webgraft capture <url> [--headed] [--attach [9222|auto] | --browser-url <url>] [--page-level] [--wait-ms 5000] [--ir capabilities.json] [--session .webgraft/session.json]
  webgraft diff <old-ir.json> <new-ir.json>
  webgraft validate <capabilities.json> [--strict] [--session <session.json>]
  webgraft list [--app <appId> | --ir capabilities.json] [--filter <keyword>]
  webgraft run <capabilityId> [--app <appId> | --ir capabilities.json] [--session .webgraft/session.json] [--args '{"k":"v"}'] [--os-dialog | --confirm | --ticket <id>] [--reason "..."] [--mode page-fetch]`);
}

function runAnalyzePipeline(target, flags) {
  return runStaticAnalysisPipeline({
    target,
    siteProfilePath: flags.site ? String(flags.site) : '',
    extraUrls: flags['extra-url'] ? String(flags['extra-url']) : '',
    repoPath: flags.repo ? String(flags.repo) : '',
    openApiPath: flags.openapi ? String(flags.openapi) : '',
    baseUrl: flags['base-url'] ? String(flags['base-url']) : '',
    prefixes: flags.prefix ? String(flags.prefix) : '',
    expectedPermissions: flags['check-permissions'] ? String(flags['check-permissions']) : '',
    maxChunks: flags['max-chunks'] ? Number(flags['max-chunks']) : 100,
    allowCrossOrigin: flags['allow-cross-origin'] === undefined ? undefined : Boolean(flags['allow-cross-origin'])
  });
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

  if (cmd === 'demo') {
    await runStandaloneDemo({ json: Boolean(flags.json) });
    return;
  }

  if (cmd === 'doctor') {
    const report = await runDoctorChecks({
      homeDir,
      attachPort: flags.attach !== undefined ? resolveAttachPort(flags.attach, 'auto') : undefined,
      browserUrl: requiredStringFlag(flags['browser-url'], '--browser-url'),
      userDataDir: requiredStringFlag(flags['user-data-dir'], '--user-data-dir'),
      siteProfilePath: requiredStringFlag(flags.site, '--site'),
      targetUrl: requiredStringFlag(flags.url, '--url') || positional[0] || '',
      appId: requiredStringFlag(flags.app, '--app')
    });
    if (flags.json) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(
        `webgraft doctor (${report.status.toUpperCase()}) — ok=${report.summary.ok}, warn=${report.summary.warn}, error=${report.summary.error}`
      );
      for (const c of report.checks) {
        const tag = c.status === 'ok' ? '[OK]  ' : c.status === 'warn' ? '[WARN]' : '[ERR] ';
        console.log(`  ${tag} ${c.name}: ${c.message}`);
        if (c.hint) console.log(`         hint: ${c.hint}`);
      }
    }
    if (!report.ok) process.exitCode = 1;
    return;
  }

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
    const target = positional[0] || '';
    if (!target && !flags.site) throw new Error('connect requires <url-or-dist-dir> or --site <profile.json>');
    const res = await runConnectWorkflow({
      homeDir,
      target,
      siteProfilePath: flags.site ? String(flags.site) : '',
      name: flags.name ? String(flags.name) : '',
      extraUrls: flags['extra-url'] ? String(flags['extra-url']) : '',
      repoPath: flags.repo ? String(flags.repo) : '',
      openApiPath: flags.openapi ? String(flags.openapi) : '',
      baseUrl: flags['base-url'] ? String(flags['base-url']) : '',
      prefixes: flags.prefix ? String(flags.prefix) : '',
      expectedPermissions: flags['check-permissions'] ? String(flags['check-permissions']) : '',
      diffFromPath: flags.diff ? String(flags.diff) : '',
      mergeExisting: !flags.fresh,
      loginMode: flags.headed ? 'headed' : flags.attach || flags['browser-url'] ? 'attach' : 'none',
      attachPort: resolveAttachPort(flags.attach),
      browserUrl: requiredStringFlag(flags['browser-url'], '--browser-url'),
      waitMs: flags['wait-ms'] ? Number(flags['wait-ms']) : undefined,
      forcePageLevel: Boolean(flags['page-level']),
      allowCrossOrigin: flags['allow-cross-origin'] === undefined ? undefined : Boolean(flags['allow-cross-origin']),
      allowCrossOriginCapture: Boolean(flags['allow-cross-origin']),
      verify: flags.verify !== false && flags.verify !== 'false' && !flags['no-verify'],
      maxChunks: flags['max-chunks'] ? Number(flags['max-chunks']) : 100
    });
    const { ir, saved, session, captured, captureNote, verifyReport, diff: diffReport, elapsedMs } = res;
    const capturedMeta = captured
      ? {
          trafficCount: captured.trafficCount,
          runtimeScriptCount: captured.runtimeScriptCount,
          runtimeScriptEndpoints: (captured.runtimeScriptCandidates || []).length,
          runtimeScriptStats: captured.runtimeScriptStats || undefined,
          browserLevel: captured.browserLevel,
          reconnected: captured.reconnected || undefined,
          note: captureNote
        }
      : undefined;
    console.log(
      JSON.stringify(
        {
          ok: true,
          schemaVersion: ir.schemaVersion,
          appId: saved.meta.appId,
          homeDir,
          elapsedMs,
          capture: capturedMeta,
          runManifest: ir.runManifest,
          stats: ir.stats,
          permissionAudit: ir.permissionAudit || undefined,
          readiness: verifyReport?.readinessSummary || undefined,
          probeBreakdown: verifyReport?.probeBreakdown || undefined,
          diff: diffReport || undefined,
          session: redactSession(session)
        },
        null,
        2
      )
    );
    return;
  }

  if (cmd === 'import') {
    const format = String(positional[0] || '').toLowerCase();
    const filePath = format === 'har' ? positional[1] : positional[0];
    if (format !== 'har' || !filePath) {
      throw new Error('Usage: webgraft import har <file.har> [--app <appId> | --name <appId>] [--out capabilities.json]');
    }
    const res = await runHarvestWorkflow({
      homeDir,
      mode: 'har',
      harPath: filePath,
      appId: flags.app ? String(flags.app) : '',
      name: flags.name ? String(flags.name) : '',
      baseUrl: flags['base-url'] ? String(flags['base-url']) : '',
      prefixes: flags.prefix ? String(flags.prefix) : '',
      expectedPermissions: flags['check-permissions'] ? String(flags['check-permissions']) : '',
      diffFromPath: flags.diff ? String(flags.diff) : '',
      allowCrossOrigin: Boolean(flags['allow-cross-origin']),
      verify: Boolean(flags.verify),
      workflowGoal: stringFlag(flags.goal),
      workflowId: stringFlag(flags['workflow-id']),
      outPath: stringFlag(flags.out),
      playbookPath: stringFlag(flags.playbook)
    });
    const {
      ir,
      saved,
      session,
      captured,
      compiledWorkflows,
      harFile,
      delta,
      verifyReport,
      verifySkipped,
      verifyNote,
      principalCaptured,
      principalNote,
      diff: diffReport,
      elapsedMs
    } = res;
    console.log(
      JSON.stringify(
        {
          ok: true,
          schemaVersion: ir.schemaVersion,
          source: 'har',
          harFile,
          appId: saved.meta.appId,
          elapsedMs,
          delta,
          imported: {
            totalHarEntries: captured.totalHarEntries,
            trafficCount: captured.trafficCount,
            runtimeScriptCount: captured.runtimeScriptCount,
            runtimeScriptEndpoints: (captured.runtimeScriptCandidates || []).length,
            permissionGatesExtracted: (captured.runtimeScriptPermissionGates || []).length,
            workflowsCompiled: (compiledWorkflows || []).length
          },
          workflows: compiledWorkflows?.length
            ? compiledWorkflows.map((w) => ({
                id: w.id,
                goal: w.goal,
                stepsCount: w.steps?.length || 0,
                inputs: (w.inputs || []).map((i) => (typeof i === 'string' ? i : i?.name)).filter(Boolean),
                requiresApproval: Boolean(w.approvalCollapse?.requiresApproval)
              }))
            : undefined,
          runManifest: ir.runManifest,
          stats: ir.stats,
          permissionAudit: ir.permissionAudit || undefined,
          readiness: verifyReport?.readinessSummary || undefined,
          probeBreakdown: verifyReport?.probeBreakdown || undefined,
          verifySkipped,
          verifyNote,
          principalCaptured,
          principalNote,
          diff: diffReport || undefined,
          session: redactSession(session)
        },
        null,
        2
      )
    );
    return;
  }

  if (cmd === 'record') {
    const targetOrAppId = positional[0];
    if (!targetOrAppId) {
      throw new Error('Usage: webgraft record <appId-or-url> [--attach [9222] | --headed] [--wait-ms 25000] --goal "<business goal>"');
    }
    const isDirectUrl = /^https?:\/\//i.test(targetOrAppId);
    const seenLive = new Set();
    const res = await runHarvestWorkflow({
      homeDir,
      appId: isDirectUrl ? (flags.name ? String(flags.name) : '') : targetOrAppId,
      url: isDirectUrl ? targetOrAppId : '',
      name: flags.name ? String(flags.name) : '',
      mode: flags.headed ? 'headed' : 'attach',
      attachPort: flags.attach ? resolveAttachPort(flags.attach, 9222) : flags['browser-url'] ? undefined : 9222,
      browserUrl: requiredStringFlag(flags['browser-url'], '--browser-url'),
      forcePageLevel: Boolean(flags['page-level']),
      navigateUrl: flags.navigate ? String(flags.navigate) : '',
      interactiveWait: Boolean(flags.headed) && !flags['wait-ms'],
      waitMs: flags['wait-ms'] ? Number(flags['wait-ms']) : 25000,
      allowCrossOrigin: Boolean(flags['allow-cross-origin']),
      recordWorkflow: true,
      recordReportPath: stringFlag(flags.report),
      workflowGoal: stringFlag(flags.goal),
      workflowId: stringFlag(flags['workflow-id']),
      verify: Boolean(flags.verify),
      onTrafficEvent: (ev) => {
        if (ev.kind === 'api') {
          const sig = `${ev.method} ${ev.pathname}`;
          if (!seenLive.has(sig)) {
            seenLive.add(sig);
            process.stderr.write(`[webgraft record] ${ev.status} ${ev.method} ${ev.pathname}\n`);
          }
        }
      }
    });
    const { ir, saved, session, captured, compiledWorkflows, recordReportPath, elapsedMs } = res;
    console.log(
      JSON.stringify(
        {
          ok: true,
          schemaVersion: ir.schemaVersion,
          appId: saved.meta.appId,
          elapsedMs,
          reportPath: recordReportPath,
          trafficCaptured: captured.trafficCount,
          compiledWorkflows: (compiledWorkflows || []).map((w) => ({
            id: w.id,
            goal: w.goal,
            stepsCount: w.steps?.length || 0,
            totalDataFlowEdges: w.totalDataFlowEdges || 0,
            inputs: w.inputs,
            approvalCollapse: w.approvalCollapse
          })),
          totalWorkflowsInApp: (ir.workflows || []).length,
          session: redactSession(session)
        },
        null,
        2
      )
    );
    return;
  }

  if (cmd === 'workflows') {
    const { irPath } = resolveIrAndSessionPaths(flags, homeDir);
    const ir = JSON.parse(await fs.readFile(irPath, 'utf8'));
    const wfs = Array.isArray(ir.workflows) ? ir.workflows : [];
    console.log(
      JSON.stringify(
        {
          total: wfs.length,
          workflows: wfs.map((w) => ({
            id: w.id,
            goal: w.goal || '',
            stepsCount: w.steps?.length || 0,
            totalDataFlowEdges: w.totalDataFlowEdges || 0,
            inputs: w.inputs || [],
            approvalCollapse: w.approvalCollapse || null
          }))
        },
        null,
        2
      )
    );
    return;
  }

  if (cmd === 'run-workflow') {
    const workflowId = positional[0];
    if (!workflowId) throw new Error('run-workflow requires <workflowId>');
    const { irPath, sessionPath } = resolveIrAndSessionPaths(flags, homeDir);
    const ir = JSON.parse(await fs.readFile(irPath, 'utf8'));
    const session = await loadSession(sessionPath);
    const allApps = await listRegisteredApps({ homeDir }).catch(() => []);
    const allSessions = allApps.map((a) => a.session).filter(Boolean);
    if (session && !allSessions.includes(session)) allSessions.unshift(session);
    const args = parseJsonObjectFlag(flags.args, '--args');
    const ticketId = stringFlag(flags.ticket);
    const useOsDialog = Boolean(flags['os-dialog'] || flags['native-approval']);
    const result = await executeWorkflow({
      ir,
      appName: stringFlag(flags.app) || stringFlag(flags.name) || 'portal',
      workflowId,
      args,
      session,
      allSessions,
      approvalMode: useOsDialog ? 'os-dialog' : 'ticket',
      approvalTicketId: ticketId,
      impactSummary: stringFlag(flags.reason),
      approvalStoreDir,
      auditLogPath: resolveAuditLogPath(flags, homeDir)
    });
    console.log(JSON.stringify(result, null, 2));
    process.exitCode = result.ok ? 0 : 1;
    return;
  }

  if (cmd === 'harvest') {
    const targetOrAppId = positional[0];
    if (!targetOrAppId) throw new Error('harvest requires <appId-or-url>');
    const isDirectUrl = /^https?:\/\//i.test(targetOrAppId);
    const seenLive = new Set();
    const res = await runHarvestWorkflow({
      homeDir,
      appId: isDirectUrl ? (flags.name ? String(flags.name) : '') : targetOrAppId,
      url: isDirectUrl ? targetOrAppId : '',
      name: flags.name ? String(flags.name) : '',
      mode: flags.headed ? 'headed' : 'attach',
      attachPort: flags.attach
        ? resolveAttachPort(flags.attach, 9222)
        : flags.headed || flags['browser-url']
          ? undefined
          : 9222,
      browserUrl: requiredStringFlag(flags['browser-url'], '--browser-url'),
      forcePageLevel: Boolean(flags['page-level']),
      navigateUrl: flags.navigate ? String(flags.navigate) : '',
      interactiveWait: !flags['wait-ms'],
      waitMs: flags['wait-ms'] ? Number(flags['wait-ms']) : undefined,
      allowCrossOrigin: Boolean(flags['allow-cross-origin']),
      extraUrls: flags['extra-url'] ? String(flags['extra-url']) : '',
      prefixes: flags.prefix ? String(flags.prefix) : '',
      expectedPermissions: flags['check-permissions'] ? String(flags['check-permissions']) : '',
      diffFromPath: flags.diff ? String(flags.diff) : '',
      verify: Boolean(flags.verify),
      maxChunks: flags['max-chunks'] ? Number(flags['max-chunks']) : 100,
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
    const { ir, saved, session, captured, delta, verifyReport, diff: diffReport, elapsedMs } = res;
    console.log(
      JSON.stringify(
        {
          ok: true,
          schemaVersion: ir.schemaVersion,
          appId: saved.meta.appId,
          elapsedMs,
          browserLevel: captured.browserLevel,
          reconnected: captured.reconnected || undefined,
          delta,
          harvested: {
            trafficCount: captured.trafficCount,
            runtimeScriptCount: captured.runtimeScriptCount,
            runtimeScriptEndpoints: (captured.runtimeScriptCandidates || []).length,
            runtimeScriptStats: captured.runtimeScriptStats || undefined,
            permissionGatesExtracted: (captured.runtimeScriptPermissionGates || []).length
          },
          runManifest: ir.runManifest,
          stats: ir.stats,
          permissionAudit: ir.permissionAudit || undefined,
          readiness: verifyReport?.readinessSummary || undefined,
          probeBreakdown: verifyReport?.probeBreakdown || undefined,
          diff: diffReport || undefined,
          session: redactSession(session)
        },
        null,
        2
      )
    );
    return;
  }

  if (cmd === 'compile') {
    const target = positional[0] || '';
    if (!target && !flags.site) throw new Error('compile requires <url-or-dist-dir> or --site <profile.json>');
    const t0 = performance.now();
    const outPath = path.resolve(String(flags.out || 'capabilities.json'));
    const playbookPath = path.resolve(path.dirname(outPath), String(flags.playbook || 'CAPABILITIES.md'));
    const sessionPath = path.resolve(String(flags.session || '.webgraft/session.json'));

    const analyzed = await runAnalyzePipeline(target, flags);
    const portalName = String(flags.name || analyzed.siteProfile?.name || 'portal');
    const loadedSession = await loadSession(sessionPath);
    let targetOrigin = '';
    if (analyzed.meta.baseUrl) {
      try {
        targetOrigin = new URL(analyzed.meta.baseUrl).origin;
      } catch {
        targetOrigin = '';
      }
    }
    const sessionOriginMatches =
      Boolean(flags.session) ||
      !targetOrigin ||
      !loadedSession?.origin ||
      loadedSession.origin === targetOrigin;
    let session = sessionOriginMatches ? loadedSession : null;
    let capturedSummary = null;

    const captureTargetUrl = /^https?:\/\//i.test(target) ? target : analyzed.meta.baseUrl;
    if (analyzed.isUrl && captureTargetUrl && (flags.headed || flags.attach || flags['browser-url'] || flags.capture)) {
      const captured = await captureSessionViaCdp(captureTargetUrl, {
        headed: Boolean(flags.headed),
        attachPort: resolveAttachPort(flags.attach),
        browserUrl: requiredStringFlag(flags['browser-url'], '--browser-url'),
        forcePageLevel: Boolean(flags['page-level']),
        waitMs: flags['wait-ms'] ? Number(flags['wait-ms']) : undefined,
        allowCrossOrigin: Boolean(flags['allow-cross-origin']),
        apiBaseUrls: analyzed.meta.apiBaseUrls,
        tokenKeys: analyzed.meta.staticAuthHints?.detectedTokenKeys,
        staticAuthHeaders: analyzed.meta.staticAuthHints?.detectedHeaders
      });
      session = mergeSessions(session, captured.session);
      await saveSession(sessionPath, session);
      mergeCapturedIntoAnalysis(analyzed, captured);
      capturedSummary = {
        trafficCaptured: captured.trafficCount,
        runtimeScriptCount: captured.runtimeScriptCount,
        session: redactSession(session)
      };
    }

    const ir = mergeCapabilities(analyzed.allCandidates, { ...analyzed.meta, session });
    if (session?.principal) applyPersonalScopeToIr(ir, session.principal);
    let verifyReport = null;
    if (flags.verify && analyzed.isUrl) {
      verifyReport = await verifyReadCapabilities({
        ir,
        session,
        limit: flags.limit ? Number(flags.limit) : 25
      });
    }

    const elapsedMs = Math.round(performance.now() - t0);
    if (ir.runManifest) ir.runManifest.elapsedMs = elapsedMs;
    const playbookMd = renderCapabilitiesPlaybook(ir, { portalName });
    await fs.writeFile(outPath, JSON.stringify(ir, null, 2), 'utf8');
    await fs.writeFile(playbookPath, playbookMd, 'utf8');
    const diffReport = await computeOptionalDiff(flags.diff, ir);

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
            schemaVersion: ir.schemaVersion,
            out: outPath,
            playbook: playbookPath,
            elapsedMs,
            chunksAnalyzed: analyzed.meta.chunkCount,
            runManifest: ir.runManifest,
            apiBaseUrls: ir.target.apiBaseUrls,
            authHints: ir.target.authHints,
            stats: ir.stats,
            permissionAudit: ir.permissionAudit || undefined,
            unresolved: ir.unresolved,
            capture: capturedSummary || undefined,
            verify: verifyReport || undefined,
            diff: diffReport || undefined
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

    const blockedForExec =
      !match.recommended ||
      match.feasibility?.canComplete === false ||
      match.feasibility?.unverifiedColdScan === true ||
      match.feasibility?.verdict === 'NEEDS_AUTH' ||
      match.feasibility?.verdict === 'AMBIGUOUS_WRITE_INTENT' ||
      match.feasibility?.verdict === 'AMBIGUOUS_INTENT';
    if (!flags.execute || blockedForExec) {
      console.log(JSON.stringify(match, null, 2));
      if (flags.execute && blockedForExec) process.exitCode = 1;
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
    if (rec.kind === 'workflow') {
      const allApps = await listRegisteredApps({ homeDir }).catch(() => []);
      const allSessions = allApps.map((a) => a.session).filter(Boolean);
      if (session && !allSessions.includes(session)) allSessions.unshift(session);
      const useOsDialog = Boolean(flags['os-dialog'] || flags['native-approval']);
      const wfExec = await executeWorkflow({
        ir,
        appName: stringFlag(flags.app) || stringFlag(flags.name) || 'portal',
        workflowId: rec.workflowId || rec.capabilityId,
        args: rec.suggestedArgs,
        session,
        allSessions,
        approvalMode: useOsDialog ? 'os-dialog' : 'ticket',
        approvalTicketId: stringFlag(flags.ticket),
        impactSummary: `Natural language request: ${query}`,
        approvalStoreDir,
        auditLogPath: resolveAuditLogPath(flags, homeDir)
      });
      console.log(JSON.stringify({ match: rec, execution: wfExec }, null, 2));
      process.exitCode = wfExec.ok ? 0 : 1;
      return;
    }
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
    const target = positional[0] || '';
    if (!target && !flags.site) throw new Error('analyze requires <url-or-dist-dir> or --site <profile.json>');
    const outPath = path.resolve(String(flags.out || 'capabilities.json'));
    const playbookPath = path.resolve(path.dirname(outPath), String(flags.playbook || 'CAPABILITIES.md'));
    const { ir, analyzed, elapsedMs, diff: diffReport } = await runAnalyzeWorkflow({
      target,
      siteProfilePath: flags.site ? String(flags.site) : '',
      extraUrls: flags['extra-url'] ? String(flags['extra-url']) : '',
      repoPath: flags.repo ? String(flags.repo) : '',
      openApiPath: flags.openapi ? String(flags.openapi) : '',
      baseUrl: flags['base-url'] ? String(flags['base-url']) : '',
      prefixes: flags.prefix ? String(flags.prefix) : '',
      expectedPermissions: flags['check-permissions'] ? String(flags['check-permissions']) : '',
      maxChunks: flags['max-chunks'] ? Number(flags['max-chunks']) : 100,
      allowCrossOrigin: flags['allow-cross-origin'] === undefined ? undefined : Boolean(flags['allow-cross-origin']),
      diffFromPath: flags.diff ? String(flags.diff) : '',
      outPath,
      playbookPath,
      portalName: flags.name ? String(flags.name) : ''
    });
    console.log(
      JSON.stringify(
        {
          ok: true,
          schemaVersion: ir.schemaVersion,
          out: outPath,
          playbook: playbookPath,
          elapsedMs,
          chunksAnalyzed: analyzed.meta.chunkCount,
          runManifest: ir.runManifest,
          apiBaseUrls: ir.target.apiBaseUrls,
          authHints: ir.target.authHints,
          stats: ir.stats,
          permissionAudit: ir.permissionAudit || undefined,
          diff: diffReport || undefined,
          capabilities: ir.capabilities.map((c) => ({
            id: c.id,
            method: c.method,
            path: c.pathTemplate,
            resolvedPathTemplate: c.resolvedPathTemplate,
            systemKeyHint: c.systemKeyHint,
            prefixCandidates: c.prefixCandidates,
            host: c.host,
            operation: c.operationName,
            safety: c.safety,
            safetyAxes: c.safetyAxes,
            safetyConflict: c.safetyConflict || undefined,
            safetyEvidence: c.safetyEvidence,
            evidenceTier: c.evidenceTier,
            confidence: c.confidence,
            confidenceEvidence: c.confidenceEvidence,
            schemaCompleteness: c.schemaCompleteness,
            evidence: c.evidence
          })),
          unresolved: ir.unresolved,
          permissionGates: ir.permissionGates
        },
        null,
        2
      )
    );
    return;
  }

  if (cmd === 'validate') {
    const targetPath = positional[0];
    if (!targetPath) throw usageError('validate requires <capabilities.json>');
    const ir = JSON.parse(await fs.readFile(path.resolve(targetPath), 'utf8'));
    const sessionFlagPath = requiredStringFlag(flags.session, '--session');
    let knownSecrets = [];
    if (sessionFlagPath) {
      const sess = await loadSession(path.resolve(sessionFlagPath));
      if (!sess) throw new Error(`Could not load session file: ${path.resolve(sessionFlagPath)}`);
      knownSecrets = extractSessionSecretValues(sess);
    }
    const report = validateIrContract(ir, {
      requireElapsedMs: Boolean(flags.strict),
      knownSecrets
    });
    console.log(
      JSON.stringify(
        {
          file: path.resolve(targetPath),
          sessionChecked: Boolean(sessionFlagPath) || undefined,
          ...report
        },
        null,
        2
      )
    );
    if (!report.ok) process.exitCode = 1;
    return;
  }

  if (cmd === 'capture') {
    const url = positional[0];
    if (!url) throw new Error('capture requires <url>');
    const t0 = performance.now();
    const irPath = path.resolve(String(flags.ir || 'capabilities.json'));
    const sessionPath = path.resolve(String(flags.session || '.webgraft/session.json'));

    let existingCandidates = [];
    let existingUnresolved = [];
    let existingPermissionGates = [];
    let existingPersonalProfile = null;
    let prevTarget = {};
    let existingRunManifest = null;
    try {
      const existingIr = JSON.parse(await fs.readFile(irPath, 'utf8'));
      prevTarget = existingIr.target || {};
      existingRunManifest = existingIr.runManifest || null;
      existingCandidates = (existingIr.capabilities || []).map((c) => ({ ...c, url: c.pathTemplate }));
      existingUnresolved = existingIr.unresolved || [];
      existingPermissionGates = existingIr.permissionGates || [];
      existingPersonalProfile = existingIr.personalProfile || null;
    } catch {
      // fresh IR
    }

    const prevStaticHeaders = extractStaticHeadersFromAuthHints(prevTarget.authHints);
    const prevSession = await loadSession(sessionPath);
    const captured = await captureSessionViaCdp(url, {
      headed: Boolean(flags.headed),
      attachPort: resolveAttachPort(flags.attach),
      browserUrl: requiredStringFlag(flags['browser-url'], '--browser-url'),
      forcePageLevel: Boolean(flags['page-level']),
      waitMs: flags['wait-ms'] ? Number(flags['wait-ms']) : undefined,
      allowCrossOrigin: Boolean(flags['allow-cross-origin']),
      apiBaseUrls: prevTarget.apiBaseUrls || [],
      tokenKeys: prevTarget.authHints?.detectedTokenKeys || [],
      staticAuthHeaders: prevStaticHeaders
    });
    const mergedSession = mergeSessions(prevSession, captured.session);
    await saveSession(sessionPath, mergedSession);

    const merged = mergeCapabilities(
      [...existingCandidates, ...captured.runtimeCandidates, ...(captured.runtimeScriptCandidates || [])],
      {
        baseUrl: prevTarget.baseUrl || new URL(url).origin,
        apiBaseUrls: [...new Set([...(prevTarget.apiBaseUrls || []), ...(captured.runtimeScriptBaseUrls || [])])],
        bundleHash: prevTarget.bundleHash,
        chunkCount: prevTarget.chunkCount || 0,
        repoPath: prevTarget.repoPath,
        resolvedPrefixes: prevTarget.resolvedPrefixes || undefined,
        staticAuthHints: prevTarget.authHints
          ? {
              detectedHeaders: prevStaticHeaders,
              usesCredentials: Boolean(
                prevTarget.authHints.usesCredentials ||
                  (prevTarget.authHints.detectedStaticSchemes || []).includes('cookie')
              ),
              detectedTokenKeys: [...(prevTarget.authHints.detectedTokenKeys || [])]
            }
          : undefined,
        unresolved: [...existingUnresolved, ...(captured.runtimeScriptUnresolved || [])],
        permissionGates: [...existingPermissionGates, ...(captured.runtimeScriptPermissionGates || [])],
        prefixHints: [...(captured.runtimeScriptPrefixHints || [])],
        hosts: existingRunManifest?.hosts || undefined,
        chunkHashes: existingRunManifest?.chunkHashes || undefined,
        session: mergedSession
      }
    );
    if (mergedSession?.principal) {
      applyPersonalScopeToIr(merged, mergedSession.principal);
    } else if (existingPersonalProfile && !merged.personalProfile) {
      merged.personalProfile = existingPersonalProfile;
    }
    const elapsedMs = Math.round(performance.now() - t0);
    if (merged.runManifest) merged.runManifest.elapsedMs = elapsedMs;
    await fs.writeFile(irPath, JSON.stringify(merged, null, 2), 'utf8');
    console.log(
      JSON.stringify(
        {
          ok: true,
          schemaVersion: merged.schemaVersion,
          elapsedMs,
          ir: irPath,
          runManifest: merged.runManifest,
          session: redactSession(mergedSession),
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
      allowInteractiveReauth: Boolean(flags['interactive-reauth'] || process.env.WEBGRAFT_INTERACTIVE_REAUTH === '1'),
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
  process.exit(Number.isInteger(err?.exitCode) ? err.exitCode : 1);
});
