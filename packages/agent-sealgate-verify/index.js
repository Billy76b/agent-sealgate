/**
 * agent-sealgate-verify
 *
 * Zero-dependency Ed25519 signature verification + online revocation check
 * for Agent Sealgate artifacts.
 *
 * A valid signature only means something if it was made by a key you trust.
 * The `publicKey` field inside a manifest is attacker-controlled: anyone can
 * generate a key pair, sign a tampered artifact and embed their own key. So
 * this library never trusts that field on its own. You must pin the issuer
 * key(s) you trust, either with the `trustedKeys` option or the
 * SEALGATE_TRUSTED_KEYS environment variable (comma-separated base64 keys).
 * With no trusted key configured, verification fails closed.
 *
 * Usage:
 *   const { verifySignature, checkRevocation, verify } = require('agent-sealgate-verify');
 *
 *   const trustedKeys = ['<issuer public key, base64>'];
 *
 *   // Offline signature check (signature + pinned issuer key)
 *   const valid = await verifySignature(artifact, { trustedKeys });
 *
 *   // Online revocation check against your own Agent Sealgate server
 *   const { revoked } = await checkRevocation(artifact.artifactId, { apiUrl: 'http://localhost:3000' });
 *
 *   // Full verify (signature + pinned key + revocation)
 *   const result = await verify(artifact, { trustedKeys, apiUrl: 'http://localhost:3000' });
 *
 * There is no hosted default. Revocation is only checked when you give an
 * API URL (option or SEALGATE_API_URL). Without one, verify() checks the
 * signature and adds a warning that revocation was not checked, unless you
 * pass requireRevocation: true, which then fails.
 */

'use strict';

const { webcrypto } = require('crypto');
const files = require('./files');
const pq = require('./pq');

const ED25519_PUBLIC_KEY_BYTES = 32;

/**
 * Decode a base64 string to a Uint8Array.
 * Works in both Node.js and browsers.
 */
function base64ToBytes(b64) {
  if (typeof Buffer !== 'undefined') {
    return new Uint8Array(Buffer.from(b64, 'base64'));
  }
  // Browser
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

function bytesToBase64(bytes) {
  if (typeof Buffer !== 'undefined') {
    return Buffer.from(bytes).toString('base64');
  }
  let binary = '';
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
  return btoa(binary);
}

/**
 * Encode a string as UTF-8 bytes.
 */
function encodeUtf8(str) {
  if (typeof TextEncoder !== 'undefined') {
    return new TextEncoder().encode(str);
  }
  return new Uint8Array(Buffer.from(str, 'utf8'));
}

/**
 * Normalise a base64 Ed25519 public key so that equivalent encodings compare
 * equal. Returns null for anything that is not a 32-byte key.
 */
function normalizeKey(key) {
  if (typeof key !== 'string' || key.trim() === '') return null;
  const bytes = base64ToBytes(key.trim());
  if (bytes.length !== ED25519_PUBLIC_KEY_BYTES) return null;
  return bytesToBase64(bytes);
}

function keySet(source, envName) {
  if (source === undefined || source === null) {
    source = typeof process !== 'undefined' && process.env ? process.env[envName] : undefined;
  }
  if (!source) return new Set();
  const list = Array.isArray(source) ? source : String(source).split(',');
  const keys = new Set();
  for (const k of list) {
    const n = normalizeKey(k);
    if (n) keys.add(n);
  }
  return keys;
}

/**
 * Build the set of trusted issuer keys from an option value (array or
 * comma-separated string) or, failing that, SEALGATE_TRUSTED_KEYS. Keys in
 * revokedKeys (or SEALGATE_REVOKED_KEYS) are removed, so a leaked old issuer
 * key stops verifying even if it is still listed as trusted.
 */
function resolveTrustedKeys(trustedKeys, revokedKeys) {
  const keys = keySet(trustedKeys, 'SEALGATE_TRUSTED_KEYS');
  for (const r of keySet(revokedKeys, 'SEALGATE_REVOKED_KEYS')) keys.delete(r);
  return keys;
}

/**
 * The accounts whose seals you accept, from an option (array or comma-separated
 * string) or SEALGATE_TRUSTED_USERS. null means no list was given.
 */
function resolveTrustedUsers(trustedUsers) {
  let source = trustedUsers;
  if (source === undefined || source === null) {
    source = typeof process !== 'undefined' && process.env ? process.env.SEALGATE_TRUSTED_USERS : '';
    if (!source) return null;
  }
  const list = Array.isArray(source) ? source : String(source).split(',');
  return new Set(list.map((u) => String(u).trim()).filter(Boolean));
}

/**
 * True if `publicKey` is one of the trusted issuer keys.
 */
function isTrustedKey(publicKey, trustedKeys) {
  const keys = trustedKeys instanceof Set ? trustedKeys : resolveTrustedKeys(trustedKeys);
  const n = normalizeKey(publicKey);
  return n !== null && keys.has(n);
}

/**
 * The exact bytes Agent Sealgate signs.
 *
 * v2 (signatureVersion: 2) binds the artifactId into the signature, so a
 * signed artifact cannot be paired with another artifact's id to dodge a
 * revocation check.
 * v1 (legacy, no signatureVersion) signs { code, type, userId, timestamp } only.
 */
function canonicalMessage(artifact) {
  const { code, type, userId, timestamp } = artifact;
  if (artifact.signatureVersion === 3) return files.canonicalV3(artifact);
  if (artifact.signatureVersion === 2) {
    const artifactId = artifact.artifactId || artifact.id;
    return JSON.stringify({ v: 2, artifactId, code, type, userId, timestamp });
  }
  return JSON.stringify({ code, type, userId, timestamp });
}

/**
 * Verify an Ed25519 signature on an Agent Sealgate artifact against a pinned
 * issuer key.
 *
 * Returns false when the signature does not verify OR when the artifact's
 * publicKey is not one of the trusted issuer keys, its userId is not in
 * trustedUsers (when given), or it is a v1 signature and allowLegacy is not true. Throws when the artifact
 * is malformed or when no trusted key is configured.
 *
 * @param {Object} artifact - code, type, userId, timestamp, signature, publicKey
 *                            (+ artifactId and signatureVersion for v2)
 * @param {Object} [options]
 * @param {string[]|string} [options.trustedKeys] - trusted issuer keys (base64)
 * @param {string[]|string} [options.revokedKeys] - issuer keys to refuse even if trusted
 * @param {string[]|string} [options.trustedUsers] - userIds whose seals you accept
 * @param {boolean} [options.allowLegacy=false] - accept v1 signatures
 * @param {string[]|string} [options.trustedPqKeys] - ML-DSA-65 keys; when given, the
 *   artifact must also carry a valid signature from one of them
 * @returns {Promise<boolean>}
 */
async function verifySignature(artifact, options = {}) {
  const { code, type, userId, timestamp, signature, publicKey } = artifact || {};

  if (!code || !type || !userId || !timestamp || !signature || !publicKey) {
    throw new Error(
      'Artifact is missing required fields: code, type, userId, timestamp, signature, publicKey'
    );
  }
  const bindsId = artifact.signatureVersion === 2 || artifact.signatureVersion === 3;
  if (bindsId && !(artifact.artifactId || artifact.id)) {
    throw new Error(`Artifact with signatureVersion ${artifact.signatureVersion} is missing artifactId`);
  }
  if (artifact.signatureVersion === 3 && (!artifact.path || !artifact.review)) {
    throw new Error('Artifact with signatureVersion 3 is missing path or review');
  }

  const trusted = resolveTrustedKeys(options.trustedKeys, options.revokedKeys);
  if (trusted.size === 0) {
    throw new Error(
      'No trusted issuer key configured. Pass options.trustedKeys or set SEALGATE_TRUSTED_KEYS ' +
        '(the embedded publicKey cannot be trusted on its own).'
    );
  }
  if (!isTrustedKey(publicKey, trusted)) {
    return false;
  }
  if (!bindsId && options.allowLegacy !== true) return false;
  const users = resolveTrustedUsers(options.trustedUsers);
  if (users && !users.has(userId)) return false;

  const message = encodeUtf8(canonicalMessage(artifact));
  const sigBytes = base64ToBytes(signature);
  const keyBytes = base64ToBytes(publicKey);

  const crypto = webcrypto || globalThis.crypto;

  const cryptoKey = await crypto.subtle.importKey('raw', keyBytes, { name: 'Ed25519' }, false, [
    'verify',
  ]);

  if (!(await crypto.subtle.verify('Ed25519', cryptoKey, sigBytes, message))) return false;
  const pqKeys = pq.resolvePqKeys(options.trustedPqKeys);
  return pqKeys ? pq.verifyPq(artifact, canonicalMessage(artifact), pqKeys) : true;
}

/**
 * Check whether an artifact has been revoked.
 *
 * Calls GET /api/studio/revoked/:artifactId — public, no auth required.
 *
 * @param {string} artifactId
 * @param {Object} [options]
 * @param {string} [options.apiUrl] - defaults to SEALGATE_API_URL; there is no hosted default
 * @returns {Promise<{ revoked: boolean, revokedAt?: string }>}
 */
function resolveApiUrl(apiUrl) {
  const api =
    apiUrl || (typeof process !== 'undefined' && process.env && process.env.SEALGATE_API_URL) || '';
  return api.replace(/\/+$/, '');
}

async function checkRevocation(artifactId, options = {}) {
  if (!artifactId) throw new Error('Revocation check needs an artifactId');
  const api = resolveApiUrl(options.apiUrl);
  if (!api) throw new Error('No revocation API configured (set apiUrl or SEALGATE_API_URL)');
  const url = `${api}/api/studio/revoked/${encodeURIComponent(artifactId)}`;

  let response;
  if (typeof fetch !== 'undefined') {
    response = await fetch(url);
  } else {
    // Node.js < 18 fallback via https module
    response = await nodeHttpGet(url);
  }

  if (!response.ok) {
    throw new Error(`Revocation check failed: HTTP ${response.status}`);
  }

  const json = await response.json();
  if (!json || !json.data || typeof json.data.revoked !== 'boolean') {
    throw new Error('Revocation check failed: unexpected response');
  }
  return {
    revoked: json.data.revoked,
    ...(json.data.revokedAt && { revokedAt: json.data.revokedAt }),
  };
}

/**
 * Node.js https fallback for environments without fetch.
 */
function nodeHttpGet(url) {
  return new Promise((resolve, reject) => {
    const https = require('https');
    https
      .get(url, (res) => {
        let body = '';
        res.on('data', (chunk) => (body += chunk));
        res.on('end', () => {
          resolve({
            ok: res.statusCode >= 200 && res.statusCode < 300,
            status: res.statusCode,
            json: () => Promise.resolve(JSON.parse(body)),
          });
        });
      })
      .on('error', reject);
  });
}

/**
 * Full verification: pinned issuer key, Ed25519 signature, then online
 * revocation status. Fails closed: any error (including an unreachable
 * revocation service) returns valid: false.
 *
 * @param {Object} artifact - Full artifact object including artifactId
 * @param {Object} [options]
 * @param {string[]|string} [options.trustedKeys] - trusted issuer keys (base64)
 * @param {string[]|string} [options.revokedKeys] - issuer keys to refuse even if trusted
 * @param {string} [options.apiUrl] - revocation API base URL
 * @param {boolean} [options.offline] - skip the revocation check
 * @param {boolean} [options.requireRevocation=false] - fail when no revocation API is configured
 * @param {string[]|string} [options.trustedUsers] - userIds whose seals you accept
 * @param {boolean} [options.allowLegacy=false] - accept v1 signatures, which do not bind artifactId
 * @returns {Promise<{ valid: boolean, revoked: boolean, revokedAt?: string, error?: string, warnings?: string[] }>}
 */
async function verify(artifact, options = {}) {
  const warnings = [];
  try {
    const trusted = resolveTrustedKeys(options.trustedKeys, options.revokedKeys);
    if (
      trusted.size > 0 &&
      artifact &&
      artifact.publicKey &&
      !isTrustedKey(artifact.publicKey, trusted)
    ) {
      return {
        valid: false,
        revoked: false,
        error: 'Untrusted issuer key — artifact was not signed by a key you trust',
      };
    }

    if (artifact && artifact.signatureVersion !== 2 && artifact.signatureVersion !== 3) {
      if (options.allowLegacy !== true) {
        return {
          valid: false,
          revoked: false,
          error: 'Legacy v1 signature rejected (artifactId is not signed)',
        };
      }
      warnings.push('Legacy v1 signature: artifactId is not covered by the signature');
    }

    const users = resolveTrustedUsers(options.trustedUsers);
    if (users && artifact && !users.has(artifact.userId)) {
      return {
        valid: false,
        revoked: false,
        error: 'Untrusted signer — this userId is not in your trusted users list',
      };
    }

    const signatureValid = await verifySignature(artifact, {
      trustedKeys: [...trusted],
      trustedUsers: options.trustedUsers,
      trustedPqKeys: options.trustedPqKeys,
      allowLegacy: options.allowLegacy,
    });
    if (!signatureValid) {
      return {
        valid: false,
        revoked: false,
        error: 'Signature verification failed — artifact may have been tampered with',
      };
    }

    if (!options.offline && !resolveApiUrl(options.apiUrl)) {
      if (options.requireRevocation) {
        return {
          valid: false,
          revoked: false,
          error: 'Revocation check required but no API URL is configured',
        };
      }
      warnings.push('Revocation not checked: no API URL configured');
    } else if (!options.offline) {
      const { revoked, revokedAt } = await checkRevocation(artifact.artifactId || artifact.id, {
        apiUrl: options.apiUrl,
      });
      if (revoked) {
        return { valid: false, revoked: true, revokedAt, error: 'Artifact has been revoked' };
      }
    }

    return { valid: true, revoked: false, ...(warnings.length && { warnings }) };
  } catch (err) {
    return { valid: false, revoked: false, error: err.message };
  }
}

/**
 * May an agent running this sealed file take an action? Call it before the
 * action, in the tool that performs it: the seal can't stop an agent by itself.
 *
 * The seal is verified first (same options as verify()). Anything not listed is
 * refused. An action marked 'approve' runs only if options.approve, your own
 * prompt to a person, returns true.
 *
 * @returns {Promise<{ allowed: boolean, reason: string }>}
 */
async function authorizeAction(artifact, action, options = {}) {
  const refused = (reason) => ({ allowed: false, reason });
  const seal = await verify(artifact, options);
  if (!seal.valid) return refused(seal.error || 'The seal is not valid');
  try {
    const actions = files.sealedActions(artifact);
    if (!actions) return refused('The sealed file lists no actions');
    const rule = actions.get(action);
    if (rule === 'allow') return { allowed: true, reason: 'Listed as allow' };
    if (rule !== 'approve') return refused(`${action} is not allowed by the sealed file`);
    if (typeof options.approve !== 'function') return refused(`${action} needs a person's approval`);
    return (await options.approve(action, artifact)) === true
      ? { allowed: true, reason: 'Approved by a person' }
      : refused(`${action} was not approved`);
  } catch (err) {
    return refused(err.message);
  }
}

module.exports = {
  authorizeAction,
  sealedActions: files.sealedActions,
  verifySignature,
  checkRevocation,
  verify,
  isTrustedKey,
  resolveTrustedKeys,
  canonicalMessage,
  agentFileKind: files.agentFileKind,
  sealText: files.sealText,
};
