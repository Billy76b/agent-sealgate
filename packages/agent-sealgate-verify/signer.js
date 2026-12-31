/**
 * A separate signer for an agent. It holds the agent's private key, reads the
 * sealed files itself on every request and signs what the agent asks it to.
 * The agent never sees the key and never says what its own seal is.
 *
 *   SEALGATE_SIGNER_TOKEN=... node signer.js signer.json
 *
 * This only helps if the agent can't read the key or change the signer, its
 * config or its environment: run it as another user or in another container.
 */
'use strict';

const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const path = require('path');
const { computeSeal, loadPrivateKey, signRequest } = require('./agent');

const MAX_BYTES = 1024 * 1024;
const MIN_TOKEN = 32;

function originOf(value) {
  const url = new URL(value);
  if (url.protocol !== 'https:' && url.protocol !== 'http:') throw new Error('Not an http URL');
  return url.origin;
}

/**
 * @param {Object} options
 * @param {string} options.agentId
 * @param {string} options.privateKey - base64 32-byte Ed25519 seed
 * @param {string} options.apiUrl - the Agent Sealgate server that holds the agent's record
 * @param {Array<{artifactId: string, path: string, format?: string}>} options.files
 * @param {string[]} options.allowedOrigins - the only sites it will sign for
 * @param {string} options.token - the agent sends this with every request
 * @param {string} [options.logFile] - appends one JSON line per request; no log, no signature
 * @param {function(Object)} [options.log] - receives each entry instead of the file
 * @param {number} [options.maxPerMinute=60] - signatures allowed per minute
 * @returns {import('http').Server}
 */
function createSigner(options) {
  const { agentId, privateKey, apiUrl, files, allowedOrigins, token, logFile } = options || {};
  const maxPerMinute = options?.maxPerMinute ?? 60;
  if (!Number.isInteger(maxPerMinute) || maxPerMinute < 1)
    throw new Error('maxPerMinute must be a whole number above 0');
  const log =
    options.log ||
    (logFile
      ? (entry) => fs.appendFileSync(logFile, `${JSON.stringify(entry)}\n`, { mode: 0o600 })
      : () => {});
  if (typeof token !== 'string' || token.length < MIN_TOKEN)
    throw new Error(`token must be at least ${MIN_TOKEN} characters`);
  if (!Array.isArray(files) || !files.length || files.some((f) => !f || !f.path))
    throw new Error('files must list each sealed file with its path');
  if (!Array.isArray(allowedOrigins) || !allowedOrigins.length)
    throw new Error('allowedOrigins must name the sites to sign for');
  const allowed = new Set(allowedOrigins.map(originOf));
  // Take only these fields: a precomputed hash would defeat the point
  const sealFiles = files.map(({ artifactId, path: file, format }) => ({
    artifactId,
    path: file,
    format,
  }));
  computeSeal(sealFiles); // fail at start if a file is missing
  const expected = crypto.createHash('sha256').update(`Bearer ${token}`).digest();

  let recent = []; // times of the signatures given in the last minute
  let lastBadToken = 0;
  const record = (outcome, detail) => log({ time: new Date().toISOString(), outcome, ...detail });

  return http.createServer((req, res) => {
    const reply = (status, body) => {
      res.writeHead(status, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(body));
    };
    const given = crypto
      .createHash('sha256')
      .update(String(req.headers.authorization || ''))
      .digest();
    if (!crypto.timingSafeEqual(given, expected)) {
      // Once a minute at most, so guessing can't fill the disk
      if (Date.now() - lastBadToken > 60_000) {
        lastBadToken = Date.now();
        try {
          record('refused', { reason: 'bad token' });
        } catch {
          // refused either way
        }
      }
      return reply(401, { error: 'Bad token' });
    }
    if (req.method !== 'POST' || req.url !== '/sign') return reply(404, { error: 'Not found' });

    const chunks = [];
    let size = 0;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size <= MAX_BYTES * 2) chunks.push(chunk);
    });
    req.on('end', () => {
      if (size > MAX_BYTES * 2) return reply(413, { error: 'Request is too large' });
      let method, url, body, origin;
      try {
        const input = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        ({ method, url } = input);
        if (!/^[A-Z]{3,10}$/.test(method)) throw new Error('Bad method');
        origin = originOf(url);
        if (input.bodyBase64 !== undefined) body = Buffer.from(input.bodyBase64, 'base64');
      } catch {
        return reply(400, { error: 'Send method, url and optionally bodyBase64' });
      }
      const target = new URL(url);
      // No query string in the log: it can carry secrets
      const what = {
        method,
        url: target.origin + target.pathname,
        bodySha256: body && crypto.createHash('sha256').update(body).digest('hex'),
      };
      const refuse = (status, error) => {
        try {
          record('refused', { ...what, reason: error });
        } catch {
          // refused either way
        }
        reply(status, { error });
      };
      if (!allowed.has(origin)) return refuse(403, `Not allowed to sign for ${origin}`);
      const now = Date.now();
      recent = recent.filter((t) => now - t < 60_000);
      if (recent.length >= maxPerMinute) return refuse(429, 'Too many requests this minute');
      let headers;
      try {
        headers = signRequest({ method, url, body }, { agentId, privateKey, apiUrl, sealFiles });
      } catch {
        return refuse(500, 'Could not sign: check the sealed files');
      }
      try {
        record('signed', { ...what, seal: headers['Agent-Seal'] });
      } catch {
        return reply(500, { error: 'Could not write the log, so nothing was signed' });
      }
      recent.push(now);
      reply(200, { headers });
    });
  });
}

/**
 * The agent's side: ask the signer for the headers to add to a request.
 *
 * @param {{method: string, url: string, body?: string|Buffer}} request
 * @param {{signerUrl: string, token: string}} options
 */
async function signViaSigner(request, { signerUrl, token }) {
  const res = await fetch(`${String(signerUrl).replace(/\/+$/, '')}/sign`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      method: request.method,
      url: request.url,
      bodyBase64:
        request.body === undefined ? undefined : Buffer.from(request.body).toString('base64'),
    }),
    redirect: 'error',
  });
  const json = await res.json();
  if (!res.ok) throw new Error(`Signer refused: ${json.error}`);
  return json.headers;
}

/**
 * Read a config file; paths in it are relative to the file. The key comes from
 * keyFile, or from the environment variable named by keyEnv.
 */
function loadConfig(file) {
  const config = JSON.parse(fs.readFileSync(file, 'utf8'));
  const from = (p) => path.resolve(path.dirname(file), p);
  return {
    ...config,
    privateKey: loadPrivateKey(
      config.keyEnv ? { env: config.keyEnv } : { file: from(config.keyFile) }
    ),
    files: (config.files || []).map((f) => ({ ...f, path: from(f.path) })),
    logFile: config.logFile && from(config.logFile),
  };
}

module.exports = { createSigner, signViaSigner, loadConfig };

if (require.main === module) {
  try {
    const file = process.argv[2];
    if (!file) throw new Error('Usage: node signer.js <config.json>');
    const host = process.env.SEALGATE_SIGNER_HOST || '127.0.0.1';
    const port = Number(process.env.SEALGATE_SIGNER_PORT || 8791);
    createSigner({ ...loadConfig(file), token: process.env.SEALGATE_SIGNER_TOKEN }).listen(
      port,
      host,
      () => process.stdout.write(`Signer listening on http://${host}:${port}\n`)
    );
  } catch (err) {
    console.error(err.message);
    process.exit(1);
  }
}
