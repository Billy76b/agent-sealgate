/**
 * agent-sealgate-verify/agent
 *
 * Agent identity for Agent Sealgate: an agent's own Ed25519 key, a named owner,
 * and the seal over the instruction files it runs, used to sign every HTTP
 * request the agent makes. Node.js only (uses node:crypto).
 *
 * Requests are signed as the IETF Web Bot Auth protocol describes
 * (draft-ietf-webbotauth-httpsig-protocol-01, on RFC 9421 HTTP Message
 * Signatures): tag="web-bot-auth", keyid = RFC 8037 JWK thumbprint, and a
 * Signature-Agent header naming the agent's key directory. Agent Sealgate adds an
 * Agent-Seal header, covered by the signature, holding the seal computed from
 * the instruction files the agent actually loaded. Change one byte of a sealed
 * file and the seal changes, so the agent is no longer recognised.
 *
 *   const agent = require('agent-sealgate-verify/agent');
 *   const keys = agent.generateAgentKeys();               // keep privateKey secret
 *   const seal = agent.computeSeal([{ artifactId, path: 'CLAUDE.md' }]);
 *   const proof = agent.signRegistration({ publicKey: keys.publicKey, owner, name, sealHash: seal.sealHash }, keys.privateKey);
 *   // POST /api/agents { name, owner, publicKey, artifactIds, proof } with your API key
 *
 *   const headers = agent.signRequest({ method: 'GET', url }, {
 *     agentId, privateKey: keys.privateKey, apiUrl: 'https://your-sealgate.example',
 *     sealFiles: [{ artifactId, path: 'CLAUDE.md' }],   // re-hashed on every call
 *   });
 */

'use strict';

const crypto = require('crypto');
const fs = require('fs');
const { agentFileKind, sealText } = require('./files');
const childProcess = require('child_process');

const SEAL_PREFIX = 'sealgate-seal-v1';
const REGISTER_PREFIX = 'sealgate-agent-register-v1';
const RESEAL_PREFIX = 'sealgate-agent-reseal-v1';
const ROTATE_PREFIX = 'sealgate-agent-rotate-v1';
const SIGNATURE_TAG = 'web-bot-auth';
const SEAL_HEADER = 'agent-seal';
const SIGNATURE_AGENT_HEADER = 'signature-agent';
const DIRECTORY_MEDIA_TYPE = 'application/http-message-signatures-directory+json';
const DEFAULT_MAX_AGE_SECONDS = 300;
const DEFAULT_CLOCK_SKEW_SECONDS = 30;
const LABEL = 'sig1';
const HEX64 = /^[0-9a-f]{64}$/;
const PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');
const SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

// ─── Keys ──────────────────────────────────────────────────────────────────

function decodeKey(b64, bytes) {
  if (typeof b64 !== 'string' || !/^[A-Za-z0-9+/]+={0,2}$/.test(b64)) return null;
  const raw = Buffer.from(b64, 'base64');
  return raw.length === bytes ? raw : null;
}

function privateKeyObject(privateKey) {
  const seed = decodeKey(privateKey, 32);
  if (!seed) throw new Error('privateKey must be a base64 32-byte Ed25519 seed');
  return crypto.createPrivateKey({
    key: Buffer.concat([PKCS8_PREFIX, seed]),
    format: 'der',
    type: 'pkcs8',
  });
}

function publicKeyObject(publicKey) {
  const raw = decodeKey(publicKey, 32);
  if (!raw) return null;
  return crypto.createPublicKey({
    key: Buffer.concat([SPKI_PREFIX, raw]),
    format: 'der',
    type: 'spki',
  });
}

/** A new agent key pair. Both keys are base64 raw 32-byte values. */
function generateAgentKeys() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const pub = publicKey.export({ format: 'der', type: 'spki' }).subarray(SPKI_PREFIX.length);
  const priv = privateKey.export({ format: 'der', type: 'pkcs8' }).subarray(PKCS8_PREFIX.length);
  return { publicKey: pub.toString('base64'), privateKey: priv.toString('base64') };
}

/** The base64 public key for a base64 private seed. */
function publicKeyFromPrivate(privateKey) {
  const pub = crypto.createPublicKey(privateKeyObject(privateKey));
  return pub
    .export({ format: 'der', type: 'spki' })
    .subarray(SPKI_PREFIX.length)
    .toString('base64');
}

/** RFC 8037 (Appendix A.3) JWK SHA-256 thumbprint of an Ed25519 public key. */
function jwkThumbprint(publicKey) {
  const raw = decodeKey(publicKey, 32);
  if (!raw) throw new Error('publicKey must be a base64 32-byte Ed25519 key');
  const json = `{"crv":"Ed25519","kty":"OKP","x":"${raw.toString('base64url')}"}`;
  return crypto.createHash('sha256').update(json).digest('base64url');
}

function sign(privateKey, message) {
  return crypto
    .sign(null, Buffer.from(message, 'utf8'), privateKeyObject(privateKey))
    .toString('base64');
}

function verifyEd25519(publicKey, message, signature) {
  try {
    const key = publicKeyObject(publicKey);
    const sig = Buffer.from(signature || '', 'base64');
    if (!key || sig.length !== 64) return false;
    return crypto.verify(null, Buffer.from(message, 'utf8'), key, sig);
  } catch {
    return false;
  }
}

// ─── Seal ──────────────────────────────────────────────────────────────────

/** SHA-256 hex of the exact bytes of a file. No normalisation. */
function contentHash(content) {
  return crypto.createHash('sha256').update(content).digest('hex');
}

function sealHashOf(entries) {
  if (!entries.length) throw new Error('A seal needs at least one sealed file');
  const seen = new Set();
  for (const e of entries) {
    if (seen.has(e.artifactId)) throw new Error(`Duplicate artifact in seal: ${e.artifactId}`);
    seen.add(e.artifactId);
    if (!HEX64.test(e.contentHash)) throw new Error(`Bad content hash for ${e.artifactId}`);
  }
  const sorted = [...entries].sort((a, b) => (a.artifactId < b.artifactId ? -1 : 1));
  return contentHash(
    SEAL_PREFIX + '\n' + sorted.map((e) => `${e.artifactId} ${e.contentHash}\n`).join('')
  );
}

/**
 * The seal over the instruction files an agent runs.
 * @param {Array<{artifactId: string, content?: string|Buffer, path?: string, contentHash?: string}>} files
 * @returns {{ sealHash: string, files: Array<{artifactId: string, contentHash: string}> }}
 */
function computeSeal(files) {
  if (!Array.isArray(files)) throw new Error('files must be an array');
  const entries = files.map((f) => {
    if (!f || typeof f.artifactId !== 'string')
      throw new Error('Each sealed file needs an artifactId');
    let hash = f.contentHash;
    if (f.content !== undefined) hash = contentHash(f.content);
    else if (f.path !== undefined) {
      // Markdown and text are sealed with LF endings and no BOM, so hash them that way
      const format = f.format || (agentFileKind(f.path) || {}).format || 'JSON';
      const bytes = fs.readFileSync(f.path);
      hash = contentHash(format === 'JSON' ? bytes : sealText(bytes));
    }
    if (typeof hash !== 'string')
      throw new Error(`Sealed file ${f.artifactId} needs content, path or contentHash`);
    return { artifactId: f.artifactId, contentHash: hash };
  });
  return { sealHash: sealHashOf(entries), files: entries };
}

function registrationMessage({ publicKey, owner, name, sealHash }) {
  return [REGISTER_PREFIX, publicKey, owner, name, sealHash].join('\n');
}

function resealMessage(agentId, sealHash) {
  return [RESEAL_PREFIX, agentId, sealHash].join('\n');
}

/** The proof the server needs at registration: the agent key signs who it is. */
function signRegistration(details, privateKey) {
  return sign(privateKey, registrationMessage(details));
}

/** The proof the server needs to change an agent's sealed files. */
function signReseal(agentId, sealHash, privateKey) {
  return sign(privateKey, resealMessage(agentId, sealHash));
}

function rotationMessage(agentId, publicKey, sealHash) {
  return [ROTATE_PREFIX, agentId, publicKey, sealHash].join('\n');
}

/** The proof the server needs to switch an agent to a new key: the NEW key signs. */
function signRotation(agentId, newPublicKey, sealHash, newPrivateKey) {
  return sign(newPrivateKey, rotationMessage(agentId, newPublicKey, sealHash));
}

// ─── Keeping the private key ───────────────────────────────────────────────

function run(cmd, args, runner) {
  const exec =
    runner ||
    ((c, a) =>
      childProcess.execFileSync(c, a, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }));
  return String(exec(cmd, args)).trim();
}

/**
 * Load an agent's private key without putting it in your code.
 *
 *   { keychain: { service, account } }  the operating system's key store:
 *       macOS Keychain (security), or Linux Secret Service (secret-tool).
 *       Store it first with your system's own tool, which prompts for the value:
 *         macOS:  security add-generic-password -s <service> -a <account> -w
 *         Linux:  secret-tool store --label=<service> service <service> account <account>
 *   { file: path }   a file holding the base64 key; refused if other users can read it
 *   { env: name }    an environment variable
 *
 * Windows has no built-in command-line key store reader, so use file or env
 * there (for example a file that only your user can read).
 *
 * @returns {string} the base64 private key
 */
function loadPrivateKey(source, options = {}) {
  const platform = options.platform || process.platform;
  let value;
  if (source && source.keychain) {
    const { service, account } = source.keychain;
    if (typeof service !== 'string' || !service || typeof account !== 'string' || !account) {
      throw new Error('keychain needs a service and an account');
    }
    if (platform === 'darwin') {
      value = run(
        'security',
        ['find-generic-password', '-s', service, '-a', account, '-w'],
        options.runner
      );
    } else if (platform === 'linux') {
      value = run(
        'secret-tool',
        ['lookup', 'service', service, 'account', account],
        options.runner
      );
    } else {
      throw new Error(`No supported key store on ${platform}; use { file } or { env }`);
    }
  } else if (source && source.file) {
    const st = fs.statSync(source.file);
    if (platform !== 'win32' && (st.mode & 0o077) !== 0) {
      throw new Error(`${source.file} can be read by other users; run chmod 600 on it`);
    }
    value = fs.readFileSync(source.file, 'utf8').trim();
  } else if (source && source.env) {
    value = (process.env[source.env] || '').trim();
    if (!value) throw new Error(`${source.env} is not set`);
  } else {
    throw new Error('Give one of keychain, file or env');
  }
  // Check it is a usable key before handing it back
  publicKeyFromPrivate(value);
  return value;
}

// ─── Signing requests ──────────────────────────────────────────────────────

function header(headers, name) {
  if (!headers) return undefined;
  const want = name.toLowerCase();
  for (const k of Object.keys(headers)) {
    if (k.toLowerCase() === want) {
      const v = headers[k];
      return Array.isArray(v) ? v.join(', ') : v;
    }
  }
  return undefined;
}

function bodyBytes(body) {
  if (body === undefined || body === null) return Buffer.alloc(0);
  return Buffer.isBuffer(body) ? body : Buffer.from(String(body), 'utf8');
}

function componentValue(c, url, req) {
  if (c.key !== undefined) {
    if (c.name.startsWith('@')) return null;
    const v = header(req.headers, c.name);
    if (v === undefined) return null;
    const member = parseStringDictionary(v).get(c.key);
    return member === undefined ? null : JSON.stringify(member);
  }
  switch (c.name) {
    case '@method':
      return String(req.method).toUpperCase();
    case '@authority':
      return url.host.toLowerCase();
    case '@path':
      return url.pathname;
    case '@query':
      return url.search === '' ? '?' : url.search;
    default: {
      if (c.name.startsWith('@')) return null;
      const v = header(req.headers, c.name);
      return v === undefined ? null : String(v).trim();
    }
  }
}

function buildSignatureBase(req, components, signatureParams) {
  let url;
  try {
    url = new URL(req.url);
  } catch {
    return null;
  }
  const lines = [];
  for (const c of components) {
    const v = componentValue(c, url, req);
    if (v === null) return null;
    const id = c.key !== undefined ? `"${c.name}";key="${c.key}"` : `"${c.name}"`;
    lines.push(`${id}: ${v}`);
  }
  lines.push(`"@signature-params": ${signatureParams}`);
  return lines.join('\n');
}

function directoryUrl(apiUrl, agentId) {
  return `${String(apiUrl).replace(/\/+$/, '')}/api/agents/${agentId}/directory`;
}

/**
 * Sign an outgoing request as an agent. Returns the headers to add.
 *
 * @param {{method: string, url: string, headers?: Object, body?: string|Buffer}} request
 * @param {Object} options
 * @param {string} options.agentId - the agt_... ID the server gave the agent
 * @param {string} options.privateKey - base64 32-byte Ed25519 seed
 * @param {string} [options.apiUrl] - the Agent Sealgate server that holds the agent's record
 * @param {string} [options.signatureAgent] - key directory URL (default: derived from apiUrl)
 * @param {Array} [options.sealFiles] - files to re-hash on every call (recommended)
 * @param {string} [options.sealHash] - a precomputed seal, if you hash the files yourself
 * @param {number} [options.maxAgeSeconds=60] - signature lifetime
 * @param {number} [options.now] - milliseconds, for tests
 * @param {string} [options.nonce]
 */
function signRequest(request, options) {
  const { agentId, privateKey } = options || {};
  if (typeof agentId !== 'string' || !agentId.startsWith('agt_'))
    throw new Error('agentId is required');
  const signatureAgent =
    options.signatureAgent || (options.apiUrl && directoryUrl(options.apiUrl, agentId));
  if (!signatureAgent) throw new Error('apiUrl or signatureAgent is required');
  const sealHash = options.sealFiles ? computeSeal(options.sealFiles).sealHash : options.sealHash;
  if (typeof sealHash !== 'string' || !HEX64.test(sealHash))
    throw new Error('sealFiles or sealHash is required');

  const url = new URL(request.url);
  const body = bodyBytes(request.body);
  const created = Math.floor((options.now !== undefined ? options.now : Date.now()) / 1000);
  const expires = created + (options.maxAgeSeconds || 60);
  const nonce = options.nonce || crypto.randomBytes(24).toString('base64url');
  const keyid = jwkThumbprint(publicKeyFromPrivate(privateKey));

  const added = {
    'Signature-Agent': `${LABEL}=${JSON.stringify(signatureAgent)}`,
    'Agent-Seal': sealHash,
  };
  if (body.length > 0) {
    added['Content-Digest'] =
      `sha-256=:${crypto.createHash('sha256').update(body).digest('base64')}:`;
  }

  const components = [{ name: '@method' }, { name: '@authority' }, { name: '@path' }];
  if (url.search !== '') components.push({ name: '@query' });
  if (body.length > 0) components.push({ name: 'content-digest' });
  components.push({ name: SIGNATURE_AGENT_HEADER, key: LABEL }, { name: SEAL_HEADER });

  const list = components
    .map((c) => (c.key ? `"${c.name}";key="${c.key}"` : `"${c.name}"`))
    .join(' ');
  const params =
    `(${list});created=${created};expires=${expires};keyid="${keyid}";alg="ed25519";` +
    `nonce="${nonce}";tag="${SIGNATURE_TAG}"`;

  const base = buildSignatureBase(
    { method: request.method, url: request.url, headers: { ...(request.headers || {}), ...added } },
    components,
    params
  );
  added['Signature-Input'] = `${LABEL}=${params}`;
  added.Signature = `${LABEL}=:${sign(privateKey, base)}:`;
  return added;
}

// ─── Parsing and verifying ─────────────────────────────────────────────────

function splitMembers(value) {
  const out = [];
  let depth = 0;
  let quoted = false;
  let start = 0;
  for (let i = 0; i < value.length; i++) {
    const c = value[i];
    if (quoted) {
      if (c === '\\') i++;
      else if (c === '"') quoted = false;
    } else if (c === '"') quoted = true;
    else if (c === '(') depth++;
    else if (c === ')') depth--;
    else if (c === ',' && depth === 0) {
      out.push(value.slice(start, i).trim());
      start = i + 1;
    }
  }
  out.push(value.slice(start).trim());
  return out.filter((m) => m.length > 0);
}

function parseStringDictionary(value) {
  const out = new Map();
  for (const member of splitMembers(String(value))) {
    const m = /^([a-z][a-z0-9_-]*)="((?:[^"\\]|\\.)*)"$/.exec(member);
    if (m) out.set(m[1], m[2].replace(/\\(.)/g, '$1'));
  }
  return out;
}

function parseByteDictionary(value) {
  const out = new Map();
  for (const member of splitMembers(String(value))) {
    const m = /^([a-z][a-z0-9_-]*)=:([A-Za-z0-9+/=]+):$/.exec(member);
    if (m) out.set(m[1], m[2]);
  }
  return out;
}

function parseInputMember(member) {
  const m = /^([a-z][a-z0-9_-]*)=(\((.*?)\)(.*))$/.exec(member);
  if (!m) return null;
  const [, label, raw, inner, paramText] = m;
  const components = [];
  const itemRe = /"([^"\\]*)"(?:;key="([^"\\]*)")?/g;
  const innerTrimmed = inner.trim();
  let consumed = '';
  let im;
  while ((im = itemRe.exec(innerTrimmed)) !== null) {
    components.push(im[2] !== undefined ? { name: im[1], key: im[2] } : { name: im[1] });
    consumed += im[0];
  }
  if (consumed !== innerTrimmed.replace(/\s+/g, '')) return null;
  const params = {};
  const paramRe = /;([a-z][a-z0-9_-]*)=("((?:[^"\\]|\\.)*)"|-?\d+)/g;
  let seen = '';
  let pm;
  while ((pm = paramRe.exec(paramText)) !== null) {
    params[pm[1]] = pm[3] !== undefined ? pm[3] : Number(pm[2]);
    seen += pm[0];
  }
  if (seen !== paramText.replace(/\s+/g, '')) return null;
  return { label, raw, components, params };
}

/**
 * Parse a signed agent request and check everything that needs no agent
 * record: format, coverage, freshness and Content-Digest.
 * @returns {{ok: true, value: Object} | {ok: false, error: string}}
 */
function parseAgentRequest(req, options = {}) {
  const now = Math.floor((options.now !== undefined ? options.now : Date.now()) / 1000);
  const maxAge = options.maxAgeSeconds || DEFAULT_MAX_AGE_SECONDS;
  const skew = DEFAULT_CLOCK_SKEW_SECONDS;
  const inputHeader = header(req.headers, 'signature-input');
  const sigHeader = header(req.headers, 'signature');
  if (!inputHeader || !sigHeader) return { ok: false, error: 'Request is not signed' };

  const members = splitMembers(String(inputHeader))
    .map(parseInputMember)
    .filter((m) => m && m.params.tag === SIGNATURE_TAG);
  if (members.length !== 1)
    return { ok: false, error: 'Expected exactly one web-bot-auth signature' };
  const input = members[0];
  const signature = parseByteDictionary(sigHeader).get(input.label);
  if (!signature) return { ok: false, error: 'Signature header has no matching label' };

  const { keyid, alg, nonce, created, expires } = input.params;
  if (alg !== 'ed25519') return { ok: false, error: 'Signature algorithm must be ed25519' };
  if (typeof keyid !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(keyid)) {
    return { ok: false, error: 'Signature keyid must be a JWK SHA-256 thumbprint' };
  }
  if (typeof nonce !== 'string' || nonce.length < 16 || nonce.length > 128) {
    return { ok: false, error: 'Signature needs a nonce of 16 to 128 characters' };
  }
  if (typeof created !== 'number' || typeof expires !== 'number') {
    return { ok: false, error: 'Signature needs created and expires' };
  }
  if (created > now + skew) return { ok: false, error: 'Signature was created in the future' };
  if (expires <= now - skew) return { ok: false, error: 'Signature has expired' };
  if (expires <= created || expires - created > maxAge) {
    return { ok: false, error: `Signature lifetime must be at most ${maxAge} seconds` };
  }

  let url;
  try {
    url = new URL(req.url);
  } catch {
    return { ok: false, error: 'Request URL is not absolute' };
  }
  const required = ['@method', '@authority', '@path', SEAL_HEADER];
  if (url.search !== '') required.push('@query');
  const body = bodyBytes(req.body);
  if (body.length > 0) required.push('content-digest');
  for (const c of required) {
    if (!input.components.some((x) => x.name === c && x.key === undefined)) {
      return { ok: false, error: `Signature must cover ${c}` };
    }
  }
  if (!input.components.some((x) => x.name === SIGNATURE_AGENT_HEADER && x.key === input.label)) {
    return { ok: false, error: `Signature must cover signature-agent;key="${input.label}"` };
  }
  const agentHeader = header(req.headers, SIGNATURE_AGENT_HEADER);
  const signatureAgent = agentHeader
    ? parseStringDictionary(agentHeader).get(input.label)
    : undefined;
  if (!signatureAgent)
    return { ok: false, error: 'Signature-Agent header has no member for this signature' };

  if (body.length > 0) {
    const digest = header(req.headers, 'content-digest');
    const expected = digest && parseByteDictionary(digest).get('sha-256');
    const actual = crypto.createHash('sha256').update(body).digest('base64');
    if (!expected || expected !== actual)
      return { ok: false, error: 'Body does not match Content-Digest' };
  }

  const sealHash = String(header(req.headers, SEAL_HEADER) || '').trim();
  if (!HEX64.test(sealHash))
    return { ok: false, error: 'Agent-Seal header is missing or malformed' };

  const signatureBase = buildSignatureBase(req, input.components, input.raw);
  if (signatureBase === null)
    return { ok: false, error: 'Signature covers a component that is not present' };

  return {
    ok: true,
    value: { keyid, signatureAgent, nonce, sealHash, created, expires, signatureBase, signature },
  };
}

/** Remembers nonces in memory until their signature expires. */
function createMemoryNonceStore() {
  const seen = new Map();
  return {
    async checkAndStore(key, ttlSeconds) {
      const now = Date.now();
      if (seen.size > 10000) for (const [k, exp] of seen) if (exp <= now) seen.delete(k);
      const exp = seen.get(key);
      if (exp !== undefined && exp > now) return false;
      seen.set(key, now + ttlSeconds * 1000);
      return true;
    },
  };
}

const defaultNonceStore = createMemoryNonceStore();

function isLoopback(hostname) {
  return ['localhost', '127.0.0.1', '::1', '[::1]'].includes(hostname);
}

const MAX_CACHED_AGENTS = 1000;
const recordCache = new Map();

async function getJson(url, accept) {
  const res = await fetch(url, { redirect: 'manual', headers: { accept } });
  if (res.status !== 200) {
    const err = new Error(`GET ${url} returned HTTP ${res.status}`);
    err.status = res.status;
    throw err;
  }
  return res.json();
}

/**
 * Look up an agent through its Signature-Agent URL on a trusted Agent Sealgate
 * server: fetch the key directory (JWKS), then the agent's public record.
 */
async function resolveFromServer(parsed, apiUrl, cacheSeconds = 0) {
  const base = String(apiUrl).replace(/\/+$/, '');
  let dir;
  try {
    dir = new URL(parsed.signatureAgent);
  } catch {
    throw new Error('Signature-Agent is not a URL');
  }
  if (dir.protocol !== 'https:' && !(dir.protocol === 'http:' && isLoopback(dir.hostname))) {
    throw new Error('Signature-Agent must use https');
  }
  const m = /^\/api\/agents\/(agt_[0-9a-f]+)\/directory$/.exec(dir.pathname);
  if (!m || dir.search !== '' || `${dir.origin}` !== new URL(base).origin) {
    throw new Error(
      'Signature-Agent is not an agent directory on the trusted Agent Sealgate server'
    );
  }
  const agentId = m[1];
  const cacheKey = `${base}|${agentId}`;
  const held = recordCache.get(cacheKey);
  const age = held ? Date.now() - held.at : Infinity;
  if (age < cacheSeconds * 1000) {
    if (held.error) throw new Error(held.error);
    // A key we haven't seen may be a fresh rotation: ask again, a few seconds apart
    const known = agentKeys(held.agent).some((k) => keyidOf(k.publicKey) === parsed.keyid);
    if (known || age < 5000) return held.agent;
  }
  try {
    const agent = await fetchRecord(dir, base, agentId, parsed.keyid);
    remember(cacheKey, { agent }, cacheSeconds);
    return agent;
  } catch (err) {
    // Remember "no such agent" too, so junk requests don't each reach the server
    if (err.status === 404) remember(cacheKey, { error: err.message }, cacheSeconds);
    throw err;
  }
}

function keyidOf(publicKey) {
  try {
    return jwkThumbprint(publicKey);
  } catch {
    return null;
  }
}

function remember(key, entry, cacheSeconds) {
  if (!cacheSeconds) return;
  if (recordCache.size >= MAX_CACHED_AGENTS) recordCache.delete(recordCache.keys().next().value);
  recordCache.set(key, { ...entry, at: Date.now() });
}

async function fetchRecord(dir, base, agentId, keyid) {
  const jwks = await getJson(dir.href, DIRECTORY_MEDIA_TYPE);
  const jwk = Array.isArray(jwks && jwks.keys) ? jwks.keys.find((k) => k && k.kid === keyid) : null;
  if (!jwk || jwk.kty !== 'OKP' || jwk.crv !== 'Ed25519' || typeof jwk.x !== 'string') {
    throw new Error('Key not found in the agent directory (unknown or revoked agent)');
  }
  const publicKey = Buffer.from(jwk.x, 'base64url').toString('base64');
  if (jwkThumbprint(publicKey) !== keyid) throw new Error('Directory key does not match keyid');
  const record = await getJson(`${base}/api/agents/${agentId}`, 'application/json');
  const agent = record && record.data;
  const listed = agent && agentKeys(agent).find((k) => k.publicKey === publicKey);
  if (!agent || agent.id !== agentId || !listed) {
    throw new Error('Agent record does not match its key directory');
  }
  return agent;
}

/** The keys an agent record lists (older records list only publicKey). */
function agentKeys(agent) {
  if (Array.isArray(agent.keys) && agent.keys.length)
    return agent.keys.filter((k) => k && typeof k.publicKey === 'string');
  return typeof agent.publicKey === 'string'
    ? [{ publicKey: agent.publicKey, status: 'current' }]
    : [];
}

/** Find the key that signed and say whether it may sign now. */
function keyState(agent, keyid, now) {
  const key = agentKeys(agent).find((k) => {
    try {
      return jwkThumbprint(k.publicKey) === keyid;
    } catch {
      return false;
    }
  });
  if (!key) return { key: null };
  if (key.status === 'revoked' || key.revokedAt) return { key, error: 'Agent key is revoked' };
  if (key.status === 'retired' || (key.retiresAt && Date.parse(key.retiresAt) <= now)) {
    return { key, error: 'Agent key was rotated out' };
  }
  return { key };
}

const revocationCache = new Map();

/**
 * Fetch the server's list of revoked agents and keys (GET /api/agents/revoked),
 * kept for ttlSeconds. If a refresh fails the last good list is used; with no
 * list at all the check fails, so a pinned verifier never runs blind.
 */
async function loadRevocations(url, ttlSeconds, now) {
  const cached = revocationCache.get(url);
  if (cached && cached.until > now) return cached.data;
  try {
    const json = await getJson(url, 'application/json');
    const data = json && json.data;
    if (!data || !Array.isArray(data.agents) || !Array.isArray(data.keys))
      throw new Error('bad list');
    revocationCache.set(url, { data, until: now + ttlSeconds * 1000 });
    return data;
  } catch (err) {
    if (cached) return cached.data;
    throw new Error(`Could not load the revocation list: ${err.message}`);
  }
}

/** True when the URL's host is one of the hosts you expect to be signed for. */
function authorityMatches(url, expected) {
  let target;
  try {
    target = new URL(url);
  } catch {
    return false;
  }
  return [].concat(expected).some((e) => {
    try {
      const full = String(e).includes('://') ? e : `${target.protocol}//${e}`;
      return new URL(full).host === target.host;
    } catch {
      return false;
    }
  });
}

/**
 * Verify a request signed by an Agent Sealgate agent.
 *
 * Trust comes from one of:
 *   - options.apiUrl: the Agent Sealgate server you trust (directory + record are fetched from it)
 *   - options.agents: agent records you pinned yourself (offline), as GET /api/agents/:id returns them
 *
 * options.revocationUrl (with pinned agents): the server's GET /api/agents/revoked,
 * checked at most every options.revocationTtlSeconds (default 60) so a revoked
 * agent or key stops passing within that time even though you pinned it.
 *
 * options.expectedAuthority: your own host (or a list). A request signed for any
 * other host is refused, so it can't be captured elsewhere and replayed at you.
 * Always set it, especially if you build req.url from the Host header.
 *
 * options.checks: extra async checks ({ agent, request }) => ({ verdict: 'block'|'pass', reason })
 * that run after every built-in check passes. They can only refuse a request.
 *
 * @returns {Promise<{valid: boolean, error?: string, agent?: Object}>}
 */
async function verifyAgentRequest(req, options = {}) {
  return onlyDomains(await checkAgentRequest(req, options), options.allowedDomains);
}

/** With allowedDomains set, only agents whose owner proved one of them pass. */
function onlyDomains(result, allowedDomains) {
  if (allowedDomains === undefined || !result.valid) return result;
  const domain = result.agent && result.agent.verifiedDomain;
  const allowed = Array.isArray(allowedDomains)
    ? allowedDomains.map((d) => String(d).toLowerCase())
    : [];
  return domain && allowed.includes(domain)
    ? result
    : {
        valid: false,
        error: 'Agent owner has no verified domain on the allowed list',
        agent: result.agent,
      };
}

async function checkAgentRequest(req, options) {
  try {
    const maxAge = options.maxAgeSeconds || DEFAULT_MAX_AGE_SECONDS;
    const parsed = parseAgentRequest(req, { now: options.now, maxAgeSeconds: maxAge });
    if (!parsed.ok) return { valid: false, error: parsed.error };
    const sig = parsed.value;
    if (
      options.expectedAuthority !== undefined &&
      !authorityMatches(req.url, options.expectedAuthority)
    ) {
      return { valid: false, error: 'Request was signed for a different host' };
    }

    const now = options.now || Date.now();
    let agent;
    if (options.agents) {
      const list = Array.isArray(options.agents) ? options.agents : Object.values(options.agents);
      agent = list.find((a) => a && keyState(a, sig.keyid, now).key);
      if (!agent) return { valid: false, error: 'Unknown agent key' };
      const p = new URL(sig.signatureAgent).pathname;
      if (p !== `/api/agents/${agent.id}/directory`) {
        return { valid: false, error: 'Signature-Agent does not name this agent' };
      }
      if (options.revocationUrl) {
        const rev = await loadRevocations(
          options.revocationUrl,
          options.revocationTtlSeconds ?? 60,
          Date.now()
        );
        if (rev.agents.some((a) => a && a.id === agent.id))
          return { valid: false, error: 'Agent is revoked', agent };
        const k = rev.keys.find((x) => x && x.keyid === sig.keyid);
        if (k) {
          return {
            valid: false,
            error: k.reason === 'retired' ? 'Agent key was rotated out' : 'Agent key is revoked',
            agent,
          };
        }
        const pinned = Array.isArray(agent.sealedFiles) ? agent.sealedFiles : [];
        const gone = pinned.find((f) =>
          (rev.files || []).some((x) => x && x.artifactId === f.artifactId)
        );
        if (gone)
          return {
            valid: false,
            error: `Sealed file ${gone.artifactId} is revoked or expired`,
            agent,
          };
        const current = (rev.seals || []).find((x) => x && x.agent === contentHash(agent.id));
        if (current && current.seal !== contentHash(`${agent.id}:${agent.sealHash}`)) {
          return { valid: false, error: 'Agent was resealed: update your pinned record', agent };
        }
      }
    } else if (options.apiUrl || process.env.SEALGATE_API_URL) {
      agent = await resolveFromServer(
        sig,
        options.apiUrl || process.env.SEALGATE_API_URL,
        options.cacheSeconds
      );
    } else {
      return {
        valid: false,
        error: 'No trusted Agent Sealgate server (apiUrl) or pinned agents given',
      };
    }

    if (agent.status !== 'ACTIVE') return { valid: false, error: 'Agent is revoked', agent };
    const state = keyState(agent, sig.keyid, now);
    if (!state.key) return { valid: false, error: 'Unknown agent key' };
    if (state.error) return { valid: false, error: state.error, agent };
    if (!verifyEd25519(state.key.publicKey, sig.signatureBase, sig.signature)) {
      return { valid: false, error: 'Signature does not verify' };
    }
    if (sig.sealHash !== agent.sealHash) {
      return {
        valid: false,
        error: 'Agent-Seal does not match: an instruction file changed since the agent was sealed',
        agent,
      };
    }
    const files = Array.isArray(agent.sealedFiles) ? agent.sealedFiles : [];
    if (files.length === 0 || sealHashOf(files) !== agent.sealHash) {
      return {
        valid: false,
        error: 'Agent record is inconsistent: sealed files do not hash to its seal',
        agent,
      };
    }
    const bad = files.find(
      (f) => f.valid === false || (f.expiresAt && Date.parse(f.expiresAt) <= now)
    );
    if (bad)
      return { valid: false, error: `Sealed file ${bad.artifactId} is revoked or expired`, agent };

    // Plug-in checks (for example a separate add-on) may veto, never approve
    for (const check of options.checks || []) {
      const v = await check({ agent, request: req });
      if (v && v.verdict === 'block')
        return { valid: false, error: v.reason || 'Blocked by a check', agent };
    }

    const store = options.nonceStore || defaultNonceStore;
    const fresh = await store.checkAndStore(
      `${sig.keyid}:${sig.nonce}`,
      maxAge + DEFAULT_CLOCK_SKEW_SECONDS * 2
    );
    if (!fresh) return { valid: false, error: 'Nonce was already used (replay)' };

    return { valid: true, agent };
  } catch (err) {
    return { valid: false, error: err.message };
  }
}

/**
 * Ask a trusted Agent Sealgate server to check the request (POST /api/agents/verify).
 * Simplest option when you do not want to handle nonces yourself.
 */
async function verifyWithServer(req, options = {}) {
  const apiUrl = options.apiUrl || process.env.SEALGATE_API_URL;
  if (!apiUrl) return { valid: false, error: 'apiUrl is required' };
  if (!options.expectedAuthority) return { valid: false, error: 'expectedAuthority is required' };
  try {
    const res = await fetch(`${String(apiUrl).replace(/\/+$/, '')}/api/agents/verify`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        method: req.method,
        url: req.url,
        expectedAuthority: options.expectedAuthority,
        headers: req.headers,
        body: req.body === undefined ? undefined : bodyBytes(req.body).toString('utf8'),
      }),
    });
    const json = await res.json();
    return json && json.data
      ? onlyDomains(json.data, options.allowedDomains)
      : { valid: false, error: `HTTP ${res.status}` };
  } catch (err) {
    return { valid: false, error: err.message };
  }
}

module.exports = {
  generateAgentKeys,
  publicKeyFromPrivate,
  jwkThumbprint,
  contentHash,
  computeSeal,
  registrationMessage,
  resealMessage,
  signRegistration,
  signReseal,
  rotationMessage,
  signRotation,
  loadPrivateKey,
  signRequest,
  parseAgentRequest,
  verifyAgentRequest,
  verifyWithServer,
  createMemoryNonceStore,
  SIGNATURE_TAG,
  DIRECTORY_MEDIA_TYPE,
};
