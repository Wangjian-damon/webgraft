#!/usr/bin/env node
/**
 * Release Tarball Smoke Gate (`npm run test:pack`).
 * Packs `webgraft` with `npm pack` into an isolated temp directory, unpacks it cleanly,
 * verifies all published files work standalone (only runtime `oxc-parser`), executes the
 * packaged CLI (`--help`, `analyze`, `validate --strict`), and checks IR contract compliance.
 */

import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';

const execFileAsync = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

async function main() {
  const pkg = JSON.parse(await fs.readFile(path.join(ROOT, 'package.json'), 'utf8'));
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'webgraft-pack-smoke-'));
  const unpackDir = path.join(tmpDir, 'unpacked');

  try {
    await fs.mkdir(unpackDir, { recursive: true });
    let packOut;
    if (process.env.npm_execpath) {
      ({ stdout: packOut } = await execFileAsync(
        process.execPath,
        [process.env.npm_execpath, 'pack', '--pack-destination', tmpDir],
        { cwd: ROOT }
      ));
    } else {
      const npmCmd = process.platform === 'win32' ? 'npm.cmd' : 'npm';
      ({ stdout: packOut } = await execFileAsync(npmCmd, ['pack', '--pack-destination', tmpDir], {
        cwd: ROOT,
        shell: process.platform === 'win32'
      }));
    }
    const tgzName = packOut
      .trim()
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l.endsWith('.tgz'))
      .pop();
    if (!tgzName) {
      throw new Error(`npm pack did not output a .tgz filename:\n${packOut}`);
    }
    const tgzPath = path.join(tmpDir, tgzName);
    const stat = await fs.stat(tgzPath);

    // Unpack tarball cleanly using relative paths inside tmpDir (safe on both Windows bsdtar & Git Bash GNU tar)
    await execFileAsync('tar', ['-xzf', tgzName, '-C', 'unpacked'], { cwd: tmpDir });
    const pkgDir = path.join(unpackDir, 'package');

    // Expose ONLY runtime dependency (oxc-parser + @oxc-parser native bindings) to verify zero devDep leaks!
    const pkgNodeModules = path.join(pkgDir, 'node_modules');
    await fs.mkdir(pkgNodeModules, { recursive: true });
    const linkType = process.platform === 'win32' ? 'junction' : 'dir';
    for (const depDir of ['oxc-parser', '@oxc-parser']) {
      const srcDep = path.join(ROOT, 'node_modules', depDir);
      try {
        await fs.access(srcDep);
        await fs.symlink(srcDep, path.join(pkgNodeModules, depDir), linkType);
      } catch {
        // optional binding scope
      }
    }

    const cliBin = path.join(pkgDir, 'bin', 'cli.mjs');

    // 1. Packed CLI --help
    const { stdout: helpOut } = await execFileAsync(process.execPath, [cliBin, '--help']);
    if (!helpOut.includes(`webgraft (v${pkg.version})`)) {
      throw new Error(`Packed CLI --help missing version v${pkg.version}`);
    }

    // 2. Packed CLI analyze against local intranet fixture dist/
    const fixtureDist = path.join(ROOT, 'fixtures', 'intranet-portal', 'dist');
    const outIrPath = path.join(tmpDir, 'packed-ir.json');
    const { stdout: analyzeOut } = await execFileAsync(process.execPath, [
      cliBin,
      'analyze',
      fixtureDist,
      '--out',
      outIrPath
    ]);
    const parsedAnalyze = JSON.parse(analyzeOut);
    if (!parsedAnalyze.ok || parsedAnalyze.schemaVersion !== pkg.version || parsedAnalyze.stats.total < 5) {
      throw new Error(`Packed CLI analyze returned unexpected output: ${analyzeOut.slice(0, 500)}`);
    }

    // 3. Packed CLI validate --strict on its own output
    const { stdout: valOut } = await execFileAsync(process.execPath, [cliBin, 'validate', outIrPath, '--strict']);
    const parsedVal = JSON.parse(valOut);
    if (!parsedVal.ok) {
      throw new Error(`Packed CLI IR failed strict contract validation:\n${valOut}`);
    }

    // 3b. Packed CLI standalone zero-Chrome demo (must work with zero fixtures/ outside tarball)
    const { stdout: demoOut } = await execFileAsync(process.execPath, [cliBin, 'demo', '--json']);
    const parsedDemo = JSON.parse(demoOut);
    if (
      !parsedDemo.ok ||
      parsedDemo.rbacBoundary?.verdict !== 'BLOCKED_PERMISSION' ||
      !parsedDemo.safetyGates?.readToolBlockedWrite ||
      !parsedDemo.safetyGates?.postWriteVerified ||
      !parsedDemo.selfHeal?.ok
    ) {
      throw new Error(`Packed CLI demo failed:\n${demoOut.slice(0, 500)}`);
    }

    // 4. Verify README.md & README.zh-CN.md in tarball mention v0.6.0 features
    const readme = await fs.readFile(path.join(pkgDir, 'README.md'), 'utf8');
    const readmeZh = await fs.readFile(path.join(pkgDir, 'README.zh-CN.md'), 'utf8');
    for (const [name, text] of [['README.md', readme], ['README.zh-CN.md', readmeZh]]) {
      for (const token of ['import har', '--site', '--check-permissions', 'evidenceTier', 'safetyAxes']) {
        if (!text.includes(token)) {
          throw new Error(`Packed ${name} missing required v0.6.0 documentation token: "${token}"`);
        }
      }
    }

    console.log(
      `test:pack PASSED (${tgzName}, ${stat.size} bytes | isolated runtime deps only | analyze=${parsedAnalyze.stats.total} APIs | validate --strict ok)`
    );
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true }).catch(() => {});
  }
}

main().catch((err) => {
  console.error('test:pack FAILED:', err?.message || err);
  process.exit(1);
});
