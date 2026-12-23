#!/usr/bin/env node
/**
 * SecretShield Web Guard — Store-Ready MV3 Zip Packager
 *
 * Validates extension/manifest.json against strict MV3 + minimal-permission rules,
 * verifies all referenced assets exist, builds dist/secretshield-web-guard-v1.0.0.zip
 * with manifest.json at archive root (ready for Microsoft Edge Add-ons & Chrome Web Store),
 * and prints archive integrity + SHA-256 checksum.
 */

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const ROOT = path.resolve(__dirname, '..');
const EXT_DIR = path.join(ROOT, 'extension');
const DIST_DIR = path.join(ROOT, 'dist');
const MANIFEST_PATH = path.join(EXT_DIR, 'manifest.json');

const EXPECTED_HOSTS = [
  'https://chatgpt.com/*',
  'https://chat.openai.com/*',
  'https://claude.ai/*',
  'https://chat.deepseek.com/*',
  'https://kimi.moonshot.cn/*',
  'https://gemini.google.com/*',
  'https://www.doubao.com/*',
  'https://tongyi.aliyun.com/*',
];

function validateManifest() {
  const manifest = JSON.parse(fs.readFileSync(MANIFEST_PATH, 'utf8'));

  if (manifest.manifest_version !== 3) {
    throw new Error(`Expected manifest_version 3, got ${manifest.manifest_version}`);
  }
  if (!manifest.version || !/^\d+\.\d+\.\d+$/.test(manifest.version)) {
    throw new Error(`Invalid manifest version: ${manifest.version}`);
  }
  if (!manifest.description || manifest.description.length > 132) {
    throw new Error(`Manifest description must be <= 132 chars (got ${manifest.description?.length || 0})`);
  }
  if (JSON.stringify(manifest.permissions) !== JSON.stringify(['storage'])) {
    throw new Error(`Permissions must be strictly ["storage"], got ${JSON.stringify(manifest.permissions)}`);
  }
  for (const host of manifest.host_permissions || []) {
    if (host.includes('<all_urls>') || host.includes('*://*/*')) {
      throw new Error(`Forbidden broad host permission: ${host}`);
    }
  }
  for (const expected of EXPECTED_HOSTS) {
    if (!(manifest.host_permissions || []).includes(expected)) {
      throw new Error(`Missing required AI host permission: ${expected}`);
    }
  }

  const requiredFiles = [
    manifest.background?.service_worker,
    manifest.action?.default_popup,
    ...Object.values(manifest.icons || {}),
    ...Object.values(manifest.action?.default_icon || {}),
    ...(manifest.content_scripts || []).flatMap((cs) => cs.js || []),
  ].filter(Boolean);

  for (const rel of requiredFiles) {
    const abs = path.join(EXT_DIR, rel);
    if (!fs.existsSync(abs)) {
      throw new Error(`Referenced file missing from extension/: ${rel}`);
    }
  }

  return manifest;
}

function main() {
  const manifest = validateManifest();
  fs.mkdirSync(DIST_DIR, { recursive: true });

  const zipName = `secretshield-web-guard-v${manifest.version}.zip`;
  const zipPath = path.join(DIST_DIR, zipName);
  if (fs.existsSync(zipPath)) {
    fs.unlinkSync(zipPath);
  }

  // Create clean archive from extension/ root so manifest.json is top-level
  execFileSync(
    'zip',
    ['-r', '-9', '-X', zipPath, '.', '-x', '*.DS_Store', '__MACOSX/*', '*.map'],
    { cwd: EXT_DIR, stdio: 'pipe' }
  );

  // Verify zip archive integrity
  const verifyOut = execFileSync('unzip', ['-t', zipPath], { encoding: 'utf8' });
  const stat = fs.statSync(zipPath);
  const sha256 = crypto.createHash('sha256').update(fs.readFileSync(zipPath)).digest('hex');

  console.log(`Packaged: ${zipPath}`);
  console.log(`Size:     ${stat.size} bytes (${(stat.size / 1024).toFixed(2)} KB)`);
  console.log(`SHA-256:  ${sha256}`);
  console.log('Integrity check:');
  console.log(verifyOut.trim());
}

main();
