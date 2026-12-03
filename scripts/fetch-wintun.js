#!/usr/bin/env node
'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const https = require('node:https');
const path = require('node:path');
const zlib = require('node:zlib');

const WINTUN_VERSION = '0.14.1';
const WINTUN_URL = `https://www.wintun.net/builds/wintun-${WINTUN_VERSION}.zip`;
const WINTUN_SHA256 = '07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51';

const APP_ROOT = path.resolve(__dirname, '..');
const VENDOR_DIR = path.join(APP_ROOT, 'vendor', 'wintun');
const TARGET_ARCHES = ['amd64', 'arm64'];

function downloadBuffer(url, maxRedirects = 5) {
  return new Promise((resolve, reject) => {
    const req = https.get(url, { headers: { 'User-Agent': 'tun2socks-app-builder/1.0' } }, (res) => {
      if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location && maxRedirects > 0) {
        res.resume();
        resolve(downloadBuffer(res.headers.location, maxRedirects - 1));
        return;
      }
      if (res.statusCode !== 200) {
        res.resume();
        reject(new Error(`HTTP ${res.statusCode} downloading ${url}`));
        return;
      }
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => resolve(Buffer.concat(chunks)));
      res.on('error', reject);
    });
    req.on('error', reject);
    req.setTimeout(30000, () => {
      req.destroy(new Error(`Timeout downloading ${url}`));
    });
  });
}

// Minimal ZIP central-directory extractor (supports stored=0 and deflate=8).
function extractZipEntries(zipBuf) {
  // Locate End of Central Directory (0x06054b50)
  let eocdOffset = -1;
  for (let i = zipBuf.length - 22; i >= Math.max(0, zipBuf.length - 65557); i--) {
    if (zipBuf.readUInt32LE(i) === 0x06054b50) {
      eocdOffset = i;
      break;
    }
  }
  if (eocdOffset < 0) {
    throw new Error('Invalid ZIP archive: EOCD signature not found');
  }

  const totalEntries = zipBuf.readUInt16LE(eocdOffset + 10);
  let cdOffset = zipBuf.readUInt32LE(eocdOffset + 16);
  const entries = new Map();

  for (let i = 0; i < totalEntries; i++) {
    if (zipBuf.readUInt32LE(cdOffset) !== 0x02014b50) {
      throw new Error('Invalid ZIP central directory entry');
    }
    const method = zipBuf.readUInt16LE(cdOffset + 10);
    const compSize = zipBuf.readUInt32LE(cdOffset + 20);
    const nameLen = zipBuf.readUInt16LE(cdOffset + 28);
    const extraLen = zipBuf.readUInt16LE(cdOffset + 30);
    const commentLen = zipBuf.readUInt16LE(cdOffset + 32);
    const localHeaderOffset = zipBuf.readUInt32LE(cdOffset + 42);
    const name = zipBuf.subarray(cdOffset + 46, cdOffset + 46 + nameLen).toString('utf8');

    cdOffset += 46 + nameLen + extraLen + commentLen;

    if (name.endsWith('/')) continue;

    if (zipBuf.readUInt32LE(localHeaderOffset) !== 0x04034b50) {
      throw new Error(`Invalid local file header for ${name}`);
    }
    const localNameLen = zipBuf.readUInt16LE(localHeaderOffset + 26);
    const localExtraLen = zipBuf.readUInt16LE(localHeaderOffset + 28);
    const dataStart = localHeaderOffset + 30 + localNameLen + localExtraLen;
    const compData = zipBuf.subarray(dataStart, dataStart + compSize);

    let data;
    if (method === 0) {
      data = Buffer.from(compData);
    } else if (method === 8) {
      data = zlib.inflateRawSync(compData);
    } else {
      continue;
    }
    entries.set(name, data);
  }
  return entries;
}

async function ensureWintun({ force = false } = {}) {
  const allPresent = TARGET_ARCHES.every((arch) =>
    fs.existsSync(path.join(VENDOR_DIR, arch, 'wintun.dll'))
  );
  if (allPresent && !force) {
    console.log('[fetch-wintun] wintun.dll already present in vendor/wintun/');
    return;
  }

  console.log(`[fetch-wintun] Downloading ${WINTUN_URL}...`);
  const zipBuf = await downloadBuffer(WINTUN_URL);

  const hash = crypto.createHash('sha256').update(zipBuf).digest('hex');
  if (hash !== WINTUN_SHA256) {
    throw new Error(`SHA256 mismatch for wintun-${WINTUN_VERSION}.zip: expected ${WINTUN_SHA256}, got ${hash}`);
  }
  console.log(`[fetch-wintun] SHA256 verified (${hash.slice(0, 16)}...)`);

  const entries = extractZipEntries(zipBuf);
  for (const arch of TARGET_ARCHES) {
    const entryName = `wintun/bin/${arch}/wintun.dll`;
    const dllBuf = entries.get(entryName);
    if (!dllBuf) {
      throw new Error(`Missing ${entryName} in wintun archive`);
    }
    const outDir = path.join(VENDOR_DIR, arch);
    fs.mkdirSync(outDir, { recursive: true });
    const outPath = path.join(outDir, 'wintun.dll');
    fs.writeFileSync(outPath, dllBuf);
    console.log(`[fetch-wintun] Extracted ${outPath} (${dllBuf.length} bytes)`);
  }
}

module.exports = { ensureWintun, VENDOR_DIR };

if (require.main === module) {
  const force = process.argv.includes('--force');
  ensureWintun({ force }).catch((err) => {
    console.error(`[fetch-wintun] Error: ${err.message}`);
    process.exit(1);
  });
}
