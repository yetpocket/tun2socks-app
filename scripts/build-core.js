#!/usr/bin/env node
'use strict';

const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const { ensureWintun, VENDOR_DIR } = require('./fetch-wintun');

const APP_ROOT = path.resolve(__dirname, '..');
const CORE_DIR = path.join(APP_ROOT, 'core');
const BIN_DIR = path.join(APP_ROOT, 'bin');

function mapNodePlatform(p) {
  if (p === 'win32') return 'windows';
  return p;
}

function mapNodeArch(a) {
  if (a === 'x64') return 'amd64';
  if (a === 'ia32') return '386';
  return a;
}

function parseArgs(argv) {
  let goos = mapNodePlatform(process.platform);
  let goarch = mapNodeArch(process.arch);
  let skipWintun = false;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--os' && argv[i + 1]) {
      goos = mapNodePlatform(argv[++i]);
    } else if (arg === '--arch' && argv[i + 1]) {
      goarch = mapNodeArch(argv[++i]);
    } else if (arg === '--skip-wintun') {
      skipWintun = true;
    }
  }
  return { goos, goarch, skipWintun };
}

async function main() {
  const { goos, goarch, skipWintun } = parseArgs(process.argv.slice(2));
  const ext = goos === 'windows' ? '.exe' : '';
  const outName = `tun2socks-core${ext}`;
  const outPath = path.join(BIN_DIR, outName);

  // Clean bin/ so electron-builder extraResources only bundles the target platform artifacts.
  fs.rmSync(BIN_DIR, { recursive: true, force: true });
  fs.mkdirSync(BIN_DIR, { recursive: true });

  console.log(`[build-core] Building ${outName} for ${goos}/${goarch}...`);
  execFileSync(
    'go',
    ['build', '-trimpath', '-ldflags=-s -w', '-o', outPath, '.'],
    {
      cwd: CORE_DIR,
      stdio: 'inherit',
      env: {
        ...process.env,
        CGO_ENABLED: '0',
        GOOS: goos,
        GOARCH: goarch
      }
    }
  );

  if (goos !== 'windows') {
    fs.chmodSync(outPath, 0o755);
  } else if (!skipWintun) {
    const dllSrc = path.join(VENDOR_DIR, goarch, 'wintun.dll');
    if (!fs.existsSync(dllSrc)) {
      try {
        await ensureWintun();
      } catch (err) {
        console.warn(`[build-core] Warning: could not download wintun.dll automatically: ${err.message}`);
        console.warn(`[build-core] Please place wintun.dll (${goarch}) into ${dllSrc} or ${BIN_DIR}`);
      }
    }
    if (fs.existsSync(dllSrc)) {
      const dllDst = path.join(BIN_DIR, 'wintun.dll');
      fs.copyFileSync(dllSrc, dllDst);
      console.log(`[build-core] Bundled ${dllDst}`);
    }
  }

  const stat = fs.statSync(outPath);
  console.log(`[build-core] Done: ${outPath} (${(stat.size / (1024 * 1024)).toFixed(2)} MB)`);
}

main().catch((err) => {
  console.error(`[build-core] Failed: ${err.message}`);
  process.exit(1);
});
