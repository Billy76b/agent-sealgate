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
 * @returns {import('http').Server}
 */
function createSigner(options) {
  const { agentId, privateKey, apiUrl, files, allowedOrigins, token } = options || {};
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

  return http.createServer((req, res) => {
    const reply = (status, body) => {
      res.writeHead(status, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(body));
    };
    const given = crypto
      .createHash('sha256')
      .update(String(req.headers.authorization || ''))
      .digest();
    if (!crypto.timingSafeEqual(given, expected)) return reply(401, { error: 'Bad token' });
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
      if (!allowed.has(origin)) return reply(403, { error: `Not allowed to sign for ${origin}` });
      try {
        reply(200, {
          headers: signRequest({ method, url, body }, { agentId, privateKey, apiUrl, sealFiles }),
        });
      } catch {
        reply(500, { error: 'Could not sign: check the sealed files' });
      }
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

/** Read a config file; paths in it are relative to the file. */
function loadConfig(file) {
  const config = JSON.parse(fs.readFileSync(file, 'utf8'));
  const from = (p) => path.resolve(path.dirname(file), p);
  return {
    ...config,
    privateKey: loadPrivateKey({ file: from(config.keyFile) }),
    files: (config.files || []).map((f) => ({ ...f, path: from(f.path) })),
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
