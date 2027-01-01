#!/usr/bin/env node
/**
 * agent-sealgate-scan
 *
 * CLI scanner for Agent Sealgate artifact verification.
 * Scans a directory for .sealgate.json manifest files and verifies each one.
 *
 * Usage:
 *   node packages/agent-sealgate-scan/bin/sealgate-scan.js [path] [options]
 *
 * Options:
 *   --path, -p       Directory to scan (default: .claude)
 *   --api-url        Your Agent Sealgate server's URL for revocation checks (default: SEALGATE_API_URL;
 *                    with neither set, revocation is skipped with a warning)
 *   --api-key        Agent Sealgate API key (or set SEALGATE_API_KEY env var)
 *   --trusted-key        Trusted issuer public key, base64 (repeatable).
 *                        Also read from SEALGATE_TRUSTED_KEYS (comma-separated).
 *   --trusted-keys-file  File with one trusted base64 key per line
 *   --trusted-user       userId whose seals you accept (repeatable). Also read from
 *                        SEALGATE_TRUSTED_USERS (comma-separated). Set it when the
 *                        server has open sign-up.
 *   --offline            Skip revocation check (signature only)
 *   --lenient-revocation Pass an artifact when its revocation check errors (it
 *                        fails by default once an API URL is set)
 *   --strict-revocation  Also fail when no API URL is set
 *   --revoked-key        Issuer key to refuse even if trusted (repeatable). Also
 *                        read from SEALGATE_REVOKED_KEYS.
 *   --require-agent-files  Fail when an agent file (CLAUDE.md, AGENTS.md, rules,
 *                        commands, sub-agents, skills, .mcp.json) has no seal
 *   --require <path>     Fail when this file has no seal (repeatable)
 *   --root <dir>         Repo root for sealed paths (default: nearest .git)
 *   --strict-path        Fail a file that moved since it was sealed
 *   --allow-legacy=true  Accept v1 signatures (artifactId not signed; rejected by default)
 *   --json               Output results as JSON
 *   --no-fail-revoked    Don't exit 1 when a revoked artifact is found
 *   --no-fail-unsigned   Don't exit 1 when an artifact fails verification
 *
 * Trust model: the publicKey inside a manifest is attacker-controlled, so it
 * is only accepted when it matches a pinned trusted key. With no trusted key
 * configured the scan exits 2 instead of passing.
 *
 * File binding: for a manifest named CLAUDE.md.sealgate.json, the scanner
 * also checks that the sibling CLAUDE.md is the signed text. For Markdown and
 * text seals only line endings may differ.
 */

'use strict';

const fs = require('fs');
const path = require('path');
const { webcrypto } = require('crypto');
const {
  canonicalV3,
  checkSealedFile,
  repoRoot,
  requiredSeals,
} = require('../../agent-sealgate-verify/files');

// ─── Argument parsing ────────────────────────────────────────────────────────

const args = process.argv.slice(2);

function getArg(flags, defaultVal) {
  for (let i = 0; i < args.length; i++) {
    if (flags.includes(args[i]) && args[i + 1]) return args[i + 1];
    for (const flag of flags) {
      if (args[i].startsWith(flag + '=')) return args[i].split('=').slice(1).join('=');
    }
  }
  return defaultVal;
}

function hasFlag(flags) {
  return flags.some((f) => args.includes(f));
}

function getAllArgs(flags) {
  const values = [];
  for (let i = 0; i < args.length; i++) {
    if (flags.includes(args[i]) && args[i + 1]) values.push(args[i + 1]);
    for (const flag of flags) {
      if (args[i].startsWith(flag + '=')) values.push(args[i].split('=').slice(1).join('='));
    }
  }
  return values;
}

const VALUE_FLAGS = [
  '--path',
  '-p',
  '--api-url',
  '--api-key',
  '--trusted-key',
  '--trusted-keys-file',
  '--trusted-user',
  '--revoked-key',
  '--require',
  '--root',
];
const positional = args.find((a, i) => !a.startsWith('-') && !VALUE_FLAGS.includes(args[i - 1]));
const scanPath = getArg(['--path', '-p'], positional || '.claude');
const root = path.resolve(getArg(['--root'], repoRoot(process.cwd())));
const strictPath = hasFlag(['--strict-path']);
const requireAgentFiles = hasFlag(['--require-agent-files']);
const requiredPaths = getAllArgs(['--require']);
const apiUrl = getArg(['--api-url'], process.env.SEALGATE_API_URL || '').replace(/\/+$/, '');
const apiKey = getArg(['--api-key'], process.env.SEALGATE_API_KEY || '');
const offline = hasFlag(['--offline']);
const jsonOutput = hasFlag(['--json']);
const failRevoked = !hasFlag(['--no-fail-revoked']);
const failUnsigned = !hasFlag(['--no-fail-unsigned']);
const strictRevocation = hasFlag(['--strict-revocation']);
const lenientRevocation = hasFlag(['--lenient-revocation']);
const allowLegacy = getArg(['--allow-legacy'], 'false') === 'true';
const trustedUsers = new Set(
  [...getAllArgs(['--trusted-user']), ...(process.env.SEALGATE_TRUSTED_USERS || '').split(',')]
    .map((u) => u.trim())
    .filter(Boolean)
);

const ED25519_PUBLIC_KEY_BYTES = 32;
const pq = require('../../agent-sealgate-verify/pq');
// --trusted-pq-key (repeatable) or SEALGATE_TRUSTED_PQ_KEYS
const pqArgs = getAllArgs(['--trusted-pq-key']);
const pqKeys = pq.resolvePqKeys(pqArgs.length ? pqArgs : undefined);

function normalizeKey(key) {
  if (typeof key !== 'string' || key.trim() === '') return null;
  const bytes = Buffer.from(key.trim(), 'base64');
  if (bytes.length !== ED25519_PUBLIC_KEY_BYTES) return null;
  return bytes.toString('base64');
}

function loadTrustedKeys() {
  const raw = [...getAllArgs(['--trusted-key'])];
  if (process.env.SEALGATE_TRUSTED_KEYS)
    raw.push(...process.env.SEALGATE_TRUSTED_KEYS.split(','));
  const file = getArg(['--trusted-keys-file'], '');
  if (file) {
    raw.push(
      ...fs
        .readFileSync(file, 'utf-8')
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter((l) => l && !l.startsWith('#'))
    );
  }
  const keys = new Set();
  for (const k of raw) {
    const n = normalizeKey(k);
    if (n) keys.add(n);
  }
  // A leaked issuer key stops verifying even if it is still listed as trusted
  const revoked = [
    ...getAllArgs(['--revoked-key']),
    ...(process.env.SEALGATE_REVOKED_KEYS || '').split(','),
  ];
  for (const k of revoked) keys.delete(normalizeKey(k));
  return keys;
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

const RESET = '\x1b[0m';
const GREEN = '\x1b[32m';
const RED = '\x1b[31m';
const YELLOW = '\x1b[33m';
const BOLD = '\x1b[1m';
const DIM = '\x1b[2m';

function color(str, c) {
  if (jsonOutput || !process.stdout.isTTY) return str;
  return `${c}${str}${RESET}`;
}

function base64ToBytes(b64) {
  return new Uint8Array(Buffer.from(b64, 'base64'));
}

function canonicalMessage(artifact) {
  const { code, type, userId, timestamp } = artifact;
  if (artifact.signatureVersion === 3) return canonicalV3(artifact);
  if (artifact.signatureVersion === 2) {
    return JSON.stringify({ v: 2, artifactId: artifact.artifactId, code, type, userId, timestamp });
  }
  return JSON.stringify({ code, type, userId, timestamp });
}

/**
 * Returns { ok, reason }. Never trusts the manifest's own publicKey unless it
 * matches a pinned trusted key.
 */
async function verifySignature(artifact, trustedKeys) {
  for (const f of ['code', 'type', 'userId', 'timestamp', 'signature', 'publicKey']) {
    if (!artifact[f]) return { ok: false, reason: `Manifest is missing ${f}` };
  }
  const bindsId = artifact.signatureVersion === 2 || artifact.signatureVersion === 3;
  if (bindsId && !artifact.artifactId) {
    return { ok: false, reason: 'Manifest is missing artifactId' };
  }
  if (!bindsId && !allowLegacy) {
    return { ok: false, reason: 'Legacy v1 signature rejected (artifactId is not signed)' };
  }
  const key = normalizeKey(artifact.publicKey);
  if (!key || !trustedKeys.has(key)) {
    return { ok: false, reason: 'Untrusted issuer key (not one of the pinned trusted keys)' };
  }

  const message = new TextEncoder().encode(canonicalMessage(artifact));
  const sigBytes = base64ToBytes(artifact.signature);
  const keyBytes = base64ToBytes(artifact.publicKey);

  const cryptoKey = await webcrypto.subtle.importKey('raw', keyBytes, { name: 'Ed25519' }, false, [
    'verify',
  ]);
  const ok = await webcrypto.subtle.verify('Ed25519', cryptoKey, sigBytes, message);
  if (!ok) return { ok: false, reason: 'Signature does not match the content' };
  if (pqKeys && !(await pq.verifyPq(artifact, canonicalMessage(artifact), pqKeys))) {
    return { ok: false, reason: 'No valid ML-DSA-65 signature from a trusted post-quantum key' };
  }
  if (trustedUsers.size && !trustedUsers.has(artifact.userId)) {
    return { ok: false, reason: 'Untrusted signer (userId is not in your trusted users list)' };
  }
  return { ok: true };
}

async function checkRevocation(artifactId) {
  const url = `${apiUrl}/api/studio/revoked/${encodeURIComponent(artifactId)}`;

  return new Promise((resolve, reject) => {
    // Plain http is allowed only for a server on this machine, so an API key
    // or a revocation answer never crosses a network unencrypted.
    const { protocol, hostname } = new URL(url);
    const loopback = ['localhost', '127.0.0.1', '::1', '[::1]'].includes(hostname);
    if (protocol !== 'https:' && !(protocol === 'http:' && loopback)) {
      reject(new Error('API URL must use https:// (plain http only for localhost)'));
      return;
    }
    const client = protocol === 'https:' ? require('https') : require('http');
    const headers = apiKey ? { 'X-API-Key': apiKey } : {};

    client
      .get(url, { headers }, (res) => {
        let body = '';
        res.on('data', (chunk) => (body += chunk));
        res.on('end', () => {
          if (res.statusCode < 200 || res.statusCode >= 300) {
            reject(new Error(`HTTP ${res.statusCode}`));
            return;
          }
          try {
            const json = JSON.parse(body);
            if (typeof json.data.revoked !== 'boolean') throw new Error('bad shape');
            resolve({ revoked: json.data.revoked, revokedAt: json.data.revokedAt });
          } catch {
            reject(new Error(`Invalid response from revocation API`));
          }
        });
      })
      .on('error', reject);
  });
}

function findManifests(dir) {
  const results = [];
  if (!fs.existsSync(dir)) return results;

  const walk = (current) => {
    for (const entry of fs.readdirSync(current, { withFileTypes: true })) {
      const full = path.join(current, entry.name);
      if (entry.isDirectory()) {
        walk(full);
      } else if (entry.name.endsWith('.sealgate.json')) {
        results.push(full);
      }
    }
  };

  walk(dir);
  return results;
}

// ─── Main ─────────────────────────────────────────────────────────────────────

async function main() {
  if (!jsonOutput) {
    console.log(color(`\nAgent Sealgate Artifact Scanner`, BOLD));
    console.log(color(`Scanning: ${path.resolve(scanPath)}\n`, DIM));
  }

  const required = requiredSeals(root, {
    agentFiles: requireAgentFiles,
    paths: requiredPaths,
  });
  const manifests = [
    ...new Set([...findManifests(scanPath), ...required.manifests].map((m) => path.resolve(m))),
  ];
  const mustFind = requireAgentFiles || requiredPaths.length > 0;

  if (manifests.length === 0 && !mustFind) {
    if (jsonOutput) {
      console.log(JSON.stringify({ scanned: 0, verified: 0, failed: 0, results: [] }));
    } else {
      console.log(color('No .sealgate.json files found.', YELLOW));
    }
    process.exit(0);
  }

  const trustedKeys = loadTrustedKeys();
  if (trustedKeys.size === 0 && manifests.length > 0) {
    const msg =
      'No trusted issuer key configured. Pass --trusted-key <base64>, --trusted-keys-file, ' +
      "or set SEALGATE_TRUSTED_KEYS. A manifest's own publicKey is never trusted by itself.";
    if (jsonOutput) {
      console.log(
        JSON.stringify({
          error: msg,
          scanned: manifests.length,
          verified: 0,
          failed: manifests.length,
        })
      );
    } else {
      console.error(color(msg, RED));
    }
    process.exit(2);
  }

  const results = required.problems.map((p) => ({
    file: path.join(root, p.path),
    artifactId: 'none',
    signatureValid: false,
    revoked: false,
    error: p.error,
  }));
  if (manifests.length === 0 && results.length === 0) {
    results.push({
      file: root,
      artifactId: 'none',
      signatureValid: false,
      revoked: false,
      error: 'No seals found',
    });
  }

  for (const manifestPath of manifests) {
    let artifact;
    try {
      artifact = JSON.parse(fs.readFileSync(manifestPath, 'utf-8'));
    } catch (err) {
      results.push({
        file: manifestPath,
        artifactId: 'unknown',
        signatureValid: false,
        revoked: false,
        error: `Parse error: ${err.message}`,
      });
      continue;
    }

    const result = {
      file: manifestPath,
      artifactId: artifact.artifactId,
      signatureValid: false,
      revoked: false,
    };

    try {
      const sig = await verifySignature(artifact, trustedKeys);
      result.signatureValid = sig.ok;
      if (!sig.ok) result.error = sig.reason;
    } catch (err) {
      result.error = `Signature error: ${err.message}`;
    }

    if (result.signatureValid) {
      const target = checkSealedFile(manifestPath, artifact, { root, strictPath });
      if (!target.ok) {
        result.signatureValid = false;
        result.error = target.error;
      } else if (target.warning) {
        result.warning = target.warning;
      }
    }

    if (artifact.signatureVersion !== 2 && artifact.signatureVersion !== 3) {
      result.warning = 'Legacy v1 signature: artifactId is not covered by the signature';
    }

    if (!offline && !apiUrl) {
      result.revocationError = 'Revocation not checked: no --api-url or SEALGATE_API_URL set';
      if (strictRevocation) result.revocationFailed = true;
    } else if (!offline) {
      try {
        const rev = await checkRevocation(artifact.artifactId);
        result.revoked = rev.revoked;
        if (rev.revokedAt) result.revokedAt = rev.revokedAt;
      } catch (err) {
        result.revocationError = `Revocation check failed (offline?): ${err.message}`;
        if (!lenientRevocation) result.revocationFailed = true;
      }
    }

    results.push(result);
  }

  const failed = results.filter((r) => !r.signatureValid || r.revoked || r.revocationFailed).length;
  const verified = results.length - failed;

  if (jsonOutput) {
    console.log(JSON.stringify({ scanned: results.length, verified, failed, results }, null, 2));
  } else {
    for (const r of results) {
      const ok = r.signatureValid && !r.revoked && !r.revocationFailed;
      const icon = ok ? color('✓', GREEN) : color('✗', RED);
      const rel = path.relative(process.cwd(), r.file);
      console.log(`  ${icon}  ${rel}`);
      if (!r.signatureValid && !r.error) console.log(color(`     → Signature invalid`, RED));
      if (r.revoked)
        console.log(color(`     → REVOKED${r.revokedAt ? ` at ${r.revokedAt}` : ''}`, RED));
      if (r.error) console.log(color(`     → ${r.error}`, RED));
      if (r.revocationError)
        console.log(color(`     → ${r.revocationError}`, r.revocationFailed ? RED : YELLOW));
      if (r.warning) console.log(color(`     → ${r.warning}`, YELLOW));
    }

    console.log('');
    if (failed === 0) {
      console.log(color(`✓ All ${verified} artifact(s) verified.`, GREEN));
    } else {
      console.log(color(`${verified} passed, ${failed} failed.`, failed > 0 ? RED : GREEN));
    }
    console.log('');
  }

  const revokedCount = results.filter((r) => r.revoked).length;
  const unsignedCount = results.filter((r) => !r.signatureValid).length;
  const revocationFailedCount = results.filter((r) => r.revocationFailed).length;

  if (
    (failRevoked && revokedCount > 0) ||
    (failUnsigned && unsignedCount > 0) ||
    revocationFailedCount > 0
  ) {
    process.exit(1);
  }
}

main().catch((err) => {
  console.error('Scanner failed:', err.message);
  process.exit(1);
});
