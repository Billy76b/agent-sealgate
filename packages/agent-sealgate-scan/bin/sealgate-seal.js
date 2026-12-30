#!/usr/bin/env node
/**
 * sealgate-seal <file>
 *
 * Sends a file to your Agent Sealgate server for review, shows what it found,
 * and writes <file>.sealgate.json next to it. The file itself is never changed.
 *
 * Options:
 *   --api-url      Your server (default: SEALGATE_API_URL)
 *   --type         Artifact type (worked out from the path for known agent files)
 *   --platform     Platform (same)
 *   --format       JSON, MARKDOWN or TEXT (same)
 *   --accept       Accept a warning category without being asked (repeatable)
 *   --trusted-key  Issuer key to check the new seal against (default: SEALGATE_TRUSTED_KEYS)
 *   --root         Repo root for the sealed path (default: nearest .git)
 *
 * The API key is read from SEALGATE_API_KEY.
 */
'use strict';

const fs = require('fs');
const path = require('path');
const readline = require('readline');
const {
  SEAL_SUFFIX,
  agentFileKind,
  sealText,
  repoRoot,
} = require('../../agent-sealgate-verify/files');
const { verifySignature } = require('../../agent-sealgate-verify');

const args = process.argv.slice(2);
const FLAGS = [
  '--api-url',
  '--type',
  '--platform',
  '--format',
  '--accept',
  '--trusted-key',
  '--root',
];
const all = (flag) => args.flatMap((a, i) => (a === flag && args[i + 1] ? [args[i + 1]] : []));
const opt = (flag, fallback = '') => all(flag)[0] || fallback;

function fail(message) {
  console.error(message);
  process.exit(1);
}

function ask(question) {
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  return new Promise((resolve) =>
    rl.question(question, (answer) => {
      rl.close();
      resolve(/^y(es)?$/i.test(answer.trim()));
    })
  );
}

async function main() {
  const file = args.find((a, i) => !a.startsWith('-') && !FLAGS.includes(args[i - 1]));
  if (!file) fail('Usage: sealgate-seal <file> [--type --platform --format --accept --api-url]');

  const api = opt('--api-url', process.env.SEALGATE_API_URL || '').replace(/\/+$/, '');
  if (!api) fail('Set --api-url or SEALGATE_API_URL');
  const { protocol, hostname } = new URL(api);
  const loopback = ['localhost', '127.0.0.1', '[::1]'].includes(hostname);
  if (protocol !== 'https:' && !(protocol === 'http:' && loopback)) {
    fail('The API URL must use https:// (plain http only for localhost)');
  }
  const apiKey = process.env.SEALGATE_API_KEY;
  if (!apiKey) fail('Set SEALGATE_API_KEY');

  const root = path.resolve(opt('--root', repoRoot(path.dirname(path.resolve(file)))));
  const relative = path.relative(root, path.resolve(file)).replace(/\\/g, '/');
  const known = agentFileKind(relative) || {};
  const type = opt('--type', known.type);
  const platform = opt('--platform', known.platform);
  const format = opt('--format', known.format);
  if (!type || !platform || !format) {
    fail(`${relative} isn't a known agent file: pass --type, --platform and --format`);
  }

  const raw = fs.readFileSync(file);
  const code = format === 'JSON' ? raw.toString('utf-8') : sealText(raw);

  const post = async (route, body) => {
    const res = await fetch(`${api}${route}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-API-Key': apiKey },
      body: JSON.stringify(body),
      redirect: 'error',
    });
    const json = await res.json().catch(() => ({}));
    if (!res.ok) {
      const error = json.error?.message || json.message || json.error || `HTTP ${res.status}`;
      fail(typeof error === 'string' ? error : JSON.stringify(error));
    }
    return json.data;
  };

  const review = await post('/api/review', { type, platform, format, code });
  console.log(`\n${relative}: ${review.status}, risk ${review.riskScore}/100`);
  for (const f of review.findings) {
    console.log(`  ${f.severity.padEnd(6)} ${f.category}: ${f.description}`);
  }
  if (review.status === 'FAILED') fail('\nThis file failed review and cannot be sealed.');

  const warned = [
    ...new Set(review.findings.filter((f) => f.severity === 'MEDIUM').map((f) => f.category)),
  ];
  const unaccepted = warned.filter((c) => !all('--accept').includes(c));
  if (format !== 'JSON' && unaccepted.length) {
    if (!process.stdin.isTTY || !(await ask(`\nSeal it with ${unaccepted.join(', ')}? [y/N] `))) {
      fail('Not sealed.');
    }
  }

  const { manifest } = await post('/api/mint', {
    reviewId: review.reviewId,
    ...(format !== 'JSON' && { path: relative, acceptFindings: warned }),
  });

  // Never write a seal that doesn't check out, or one for different text
  const trustedKeys = all('--trusted-key');
  const trust = trustedKeys.length ? trustedKeys : process.env.SEALGATE_TRUSTED_KEYS;
  if (format !== 'JSON' && (manifest.code !== code || manifest.path !== relative)) {
    fail('The server returned a seal for something else. Nothing written.');
  }
  if (!trust) {
    console.warn('\nNo trusted key given: the new seal was not checked.');
  } else if (!(await verifySignature(manifest, { trustedKeys: trust }))) {
    fail('The new seal does not verify against your trusted key. Nothing written.');
  }

  fs.writeFileSync(file + SEAL_SUFFIX, JSON.stringify(manifest, null, 2) + '\n');
  console.log(`\nSealed: ${file + SEAL_SUFFIX}`);
  if (format === 'JSON') {
    console.log('A JSON seal holds its own signed text: save manifest.code as the file.');
  }
  if (path.basename(file) === 'SKILL.md') {
    const others = fs.readdirSync(path.dirname(path.resolve(file)), { recursive: true });
    const uncovered = others.map(String).filter((f) => !/SKILL\.md(\.sealgate\.json)?$/.test(f));
    if (uncovered.length) console.log(`Not covered by this seal: ${uncovered.join(', ')}`);
  }
}

main().catch((err) => fail(err.message));
