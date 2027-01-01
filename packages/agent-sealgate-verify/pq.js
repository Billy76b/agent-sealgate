'use strict';

// Optional ML-DSA-65 (FIPS 204) check for seals that carry a second signature.
// Nothing here loads unless you pin a post-quantum key.

const ALG = 'ML-DSA-65';
const PUBLIC_KEY_BYTES = 1952;

function normalizePqKey(key) {
  if (typeof key !== 'string' || key.trim() === '') return null;
  const bytes = Buffer.from(key.trim(), 'base64');
  return bytes.length === PUBLIC_KEY_BYTES ? bytes.toString('base64') : null;
}

/**
 * Pinned post-quantum keys from an option (array or comma-separated string) or
 * SEALGATE_TRUSTED_PQ_KEYS. null means none were given. Throws when a list was
 * given but holds no usable key, so a typo can't switch the check off.
 */
function resolvePqKeys(option) {
  let source = option;
  if (source === undefined || source === null) {
    source = typeof process !== 'undefined' && process.env ? process.env.SEALGATE_TRUSTED_PQ_KEYS : '';
  }
  const list = (Array.isArray(source) ? source : String(source || '').split(','))
    .map((k) => String(k).trim())
    .filter(Boolean);
  if (!list.length) return null;
  const keys = new Set(list.map(normalizePqKey).filter(Boolean));
  if (!keys.size) throw new Error('No usable ML-DSA-65 key in the trusted post-quantum keys');
  return keys;
}

async function loadMlDsa() {
  try {
    try {
      return require('@noble/post-quantum/ml-dsa.js').ml_dsa65;
    } catch (err) {
      // The library is an ES module, which older Node versions can't require()
      if (err.code !== 'ERR_REQUIRE_ESM') throw err;
      return (await import('@noble/post-quantum/ml-dsa.js')).ml_dsa65;
    }
  } catch (err) {
    throw new Error(`Checking ML-DSA signatures needs @noble/post-quantum: ${err.message}`);
  }
}

/** True if the artifact carries a valid ML-DSA-65 signature over message from a pinned key. */
async function verifyPq(artifact, message, keys) {
  const entries = Array.isArray(artifact.signatures) ? artifact.signatures : [];
  const mlDsa = await loadMlDsa();
  const bytes = new TextEncoder().encode(message);
  return entries.some((e) => {
    const key = e && e.alg === ALG ? normalizePqKey(e.publicKey) : null;
    if (!key || !keys.has(key) || typeof e.signature !== 'string') return false;
    try {
      return mlDsa.verify(
        new Uint8Array(Buffer.from(e.signature, 'base64')),
        bytes,
        new Uint8Array(Buffer.from(key, 'base64'))
      );
    } catch {
      return false;
    }
  });
}

module.exports = { ALG, normalizePqKey, resolvePqKeys, verifyPq };
