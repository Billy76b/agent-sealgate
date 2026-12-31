/**
 * The same gate for edge code (Vercel, Cloudflare and others): standard web
 * APIs only, no Node modules. It looks agents up on your Agent Sealgate server.
 */
const MAX_AGE = 300;
const SKEW = 30;
const HEX64 = /^[0-9a-f]{64}$/;
const DIRECTORY_TYPE = 'application/http-message-signatures-directory+json';
const encoder = new TextEncoder();

const toBase64 = (buffer) => btoa(String.fromCharCode(...new Uint8Array(buffer)));
const fromBase64 = (text) =>
  Uint8Array.from(atob(text.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
const sha256 = (data) =>
  crypto.subtle.digest('SHA-256', typeof data === 'string' ? encoder.encode(data) : data);
const hex = (buffer) =>
  [...new Uint8Array(buffer)].map((b) => b.toString(16).padStart(2, '0')).join('');
const thumbprint = async (x) =>
  toBase64(await sha256(`{"crv":"Ed25519","kty":"OKP","x":"${x}"}`))
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');

/** Split a structured-field dictionary on commas that are outside quotes and lists. */
function members(value) {
  const out = [];
  let depth = 0;
  let quoted = false;
  let current = '';
  for (let i = 0; i < value.length; i++) {
    const c = value[i];
    if (quoted && c === '\\') {
      current += c + (value[++i] ?? '');
      continue;
    }
    if (c === '"') quoted = !quoted;
    else if (!quoted && c === '(') depth++;
    else if (!quoted && c === ')') depth--;
    if (c === ',' && !quoted && depth === 0) {
      out.push(current.trim());
      current = '';
    } else current += c;
  }
  if (current.trim()) out.push(current.trim());
  return out;
}

const member = (value, label, pattern) => {
  for (const m of members(value || '')) {
    const found = pattern.exec(m);
    if (found && found[1] === label) return found[2];
  }
  return undefined;
};
const stringMember = (value, label) =>
  member(value, label, /^([a-z][a-z0-9_-]*)="((?:[^"\\]|\\.)*)"$/)?.replace(/\\(.)/g, '$1');
const bytesMember = (value, label) =>
  member(value, label, /^([a-z][a-z0-9_-]*)=:([A-Za-z0-9+/=]+):$/);

/** Read and check the signature headers. Returns what is left to prove. */
async function parse(method, url, headers, body, now) {
  const fail = (error) => ({ error });
  const inputs = members(headers.get('signature-input') || '').filter((m) =>
    m.includes(';tag="web-bot-auth"')
  );
  if (inputs.length !== 1) return fail('Expected exactly one web-bot-auth signature');
  const input = /^([a-z][a-z0-9_-]*)=(\(([^)]*)\)(.*))$/.exec(inputs[0]);
  if (!input) return fail('Signature-Input is malformed');
  const [, label, raw, inner, paramText] = input;
  const components = [...inner.matchAll(/"([^"\\]*)"(?:;key="([^"\\]*)")?/g)].map((m) => ({
    name: m[1],
    key: m[2],
  }));
  const params = {};
  for (const m of paramText.matchAll(/;([a-z][a-z0-9_-]*)=(?:"([^"\\]*)"|(\d+))/g))
    params[m[1]] = m[2] ?? Number(m[3]);

  const { keyid, alg, nonce, created, expires } = params;
  if (alg !== 'ed25519') return fail('Signature algorithm must be ed25519');
  if (typeof keyid !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(keyid))
    return fail('Signature keyid must be a JWK SHA-256 thumbprint');
  if (typeof nonce !== 'string' || nonce.length < 16 || nonce.length > 128)
    return fail('Signature needs a nonce of 16 to 128 characters');
  if (typeof created !== 'number' || typeof expires !== 'number')
    return fail('Signature needs created and expires');
  if (created > now + SKEW) return fail('Signature was created in the future');
  if (expires <= now - SKEW) return fail('Signature has expired');
  if (expires <= created || expires - created > MAX_AGE)
    return fail(`Signature lifetime must be at most ${MAX_AGE} seconds`);

  const required = ['@method', '@authority', '@path', 'agent-seal'];
  if (url.search) required.push('@query');
  if (body.byteLength) required.push('content-digest');
  for (const name of required) {
    if (!components.some((c) => c.name === name && c.key === undefined))
      return fail(`Signature must cover ${name}`);
  }
  if (!components.some((c) => c.name === 'signature-agent' && c.key === label))
    return fail('Signature must cover signature-agent');
  const signatureAgent = stringMember(headers.get('signature-agent'), label);
  if (!signatureAgent) return fail('Signature-Agent header has no member for this signature');
  if (body.byteLength) {
    const given = bytesMember(headers.get('content-digest'), 'sha-256');
    if (given !== toBase64(await sha256(body))) return fail('Body does not match Content-Digest');
  }
  const sealHash = (headers.get('agent-seal') || '').trim();
  if (!HEX64.test(sealHash)) return fail('Agent-Seal header is missing or malformed');

  const lines = [];
  for (const c of components) {
    let value;
    if (c.key !== undefined) {
      const found = stringMember(headers.get(c.name), c.key);
      value = found === undefined ? null : JSON.stringify(found);
    } else if (c.name === '@method') value = method;
    else if (c.name === '@authority') value = url.host;
    else if (c.name === '@path') value = url.pathname;
    else if (c.name === '@query') value = url.search || '?';
    else value = c.name.startsWith('@') ? null : (headers.get(c.name)?.trim() ?? null);
    if (value === null) return fail('Signature covers a component that is not present');
    lines.push(`"${c.name}"${c.key !== undefined ? `;key="${c.key}"` : ''}: ${value}`);
  }
  lines.push(`"@signature-params": ${raw}`);
  const signature = bytesMember(headers.get('signature'), label);
  if (!signature) return fail('Signature header has no matching label');
  return { keyid, nonce, sealHash, signatureAgent, signature, base: lines.join('\n') };
}

/**
 * @param {Object} options - as createGate in gate.js, except that apiUrl is
 *   required and report.url defaults to <apiUrl>/api/sites/report
 */
export function createEdgeGate(options) {
  const origin = new URL(options.origin).origin;
  const api = new URL(options.apiUrl).origin;
  const mode = options.mode || 'watch';
  if (mode !== 'watch' && mode !== 'enforce') throw new Error('mode must be watch or enforce');
  const ttl = (options.cacheSeconds ?? 60) * 1000;
  const allowed = options.allowedDomains?.map((d) => String(d).toLowerCase());
  const cache = new Map();
  const nonces = new Map();
  const nonceStore = options.nonceStore || {
    async checkAndStore(key, seconds) {
      const now = Date.now();
      if (nonces.size > 10000) for (const [k, t] of nonces) if (t <= now) nonces.delete(k);
      if ((nonces.get(key) ?? 0) > now) return false;
      nonces.set(key, now + seconds * 1000);
      return true;
    },
  };

  const getJson = async (url, accept) => {
    const res = await fetch(url, { redirect: 'manual', headers: { accept } });
    if (res.status !== 200) throw new Error(`Agent lookup returned HTTP ${res.status}`);
    return res.json();
  };

  async function record(agentId, keyid) {
    const held = cache.get(agentId);
    const age = held ? Date.now() - held.at : Infinity;
    if (age < ttl && (held.keyids.includes(keyid) || age < 5000)) return held;
    const jwks = await getJson(`${api}/api/agents/${agentId}/directory`, DIRECTORY_TYPE);
    if (!jwks?.keys?.some((k) => k?.kid === keyid))
      throw new Error('Key not found in the agent directory (unknown or revoked agent)');
    const agent = (await getJson(`${api}/api/agents/${agentId}`, 'application/json'))?.data;
    if (agent?.id !== agentId) throw new Error('Agent record does not match its key directory');
    const keys = await Promise.all(
      (agent.keys || []).map(async (k) => {
        const x = k.publicKey.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
        return { ...k, x, keyid: await thumbprint(x) };
      })
    );
    const entry = { at: Date.now(), agent, keys, keyids: keys.map((k) => k.keyid) };
    if (cache.size >= 1000) cache.delete(cache.keys().next().value);
    cache.set(agentId, entry);
    return entry;
  }

  async function verify(request, url) {
    const body = request.body ? await request.clone().arrayBuffer() : new ArrayBuffer(0);
    const now = Date.now();
    const sig = await parse(request.method, url, request.headers, body, Math.floor(now / 1000));
    if (sig.error) return { ok: false, reason: sig.error };
    const dir = new URL(sig.signatureAgent);
    const found = /^\/api\/agents\/(agt_[0-9a-f]+)\/directory$/.exec(dir.pathname);
    if (!found || dir.search || dir.origin !== api)
      return { ok: false, reason: 'Signature-Agent is not on the trusted Agent Sealgate server' };
    const { agent, keys } = await record(found[1], sig.keyid);
    const no = (reason) => ({ ok: false, reason, agent });

    if (agent.status !== 'ACTIVE') return no('Agent is revoked');
    const key = keys.find((k) => k.keyid === sig.keyid);
    if (!key) return no('Unknown agent key');
    if (key.status === 'revoked' || key.revokedAt) return no('Agent key is revoked');
    if (key.status === 'retired' || (key.retiresAt && Date.parse(key.retiresAt) <= now))
      return no('Agent key was rotated out');
    const publicKey = await crypto.subtle.importKey(
      'raw',
      fromBase64(key.x),
      { name: 'Ed25519' },
      false,
      ['verify']
    );
    const good = await crypto.subtle.verify(
      { name: 'Ed25519' },
      publicKey,
      fromBase64(sig.signature),
      encoder.encode(sig.base)
    );
    if (!good) return no('Signature does not verify');
    if (sig.sealHash !== agent.sealHash)
      return no(
        'Agent-Seal does not match: an instruction file changed since the agent was sealed'
      );
    const files = agent.sealedFiles || [];
    const list = [...files]
      .sort((a, b) => (a.artifactId < b.artifactId ? -1 : 1))
      .map((f) => `${f.artifactId} ${f.contentHash}\n`)
      .join('');
    if (!files.length || hex(await sha256(`sealgate-seal-v1\n${list}`)) !== agent.sealHash)
      return no('Agent record is inconsistent: sealed files do not hash to its seal');
    if (files.some((f) => f.valid === false || (f.expiresAt && Date.parse(f.expiresAt) <= now)))
      return no('A sealed file is revoked or expired');
    if (!(await nonceStore.checkAndStore(`${sig.keyid}:${sig.nonce}`, MAX_AGE + SKEW * 2)))
      return no('Nonce was already used (replay)');
    if (allowed && !allowed.includes(agent.verifiedDomain))
      return no('Agent owner has no verified domain on the allowed list');
    return { ok: true, reason: 'Valid agent signature', agent };
  }

  function report(decision) {
    const target = options.report.url || `${api}/api/sites/report`;
    const visit = {
      at: new Date().toISOString(),
      outcome: decision.outcome,
      reason: decision.reason,
      method: decision.method,
      path: decision.path,
      agentId: decision.agent?.id,
    };
    return fetch(target, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Site-Key': options.report.key },
      body: JSON.stringify({ visits: [visit] }),
    }).then(
      () => undefined,
      () => undefined
    );
  }

  /**
   * @param {Request} request
   * @returns the decision. Pass decision.pending to waitUntil() so the report is sent.
   */
  async function check(request) {
    const { pathname, search } = new URL(request.url);
    const url = new URL(origin + pathname + search);
    const signed = request.headers.has('signature-input');
    let verdict;
    if (!signed) {
      verdict = options.requireAgent
        ? { ok: false, reason: 'A signed agent identity is required' }
        : { ok: true, reason: 'Not signed' };
    } else {
      try {
        verdict = await verify(request, url);
      } catch (err) {
        verdict = { ok: false, reason: err.message };
      }
    }
    const decision = {
      allow: verdict.ok || mode === 'watch',
      outcome: verdict.ok ? 'PASSED' : mode === 'watch' ? 'WOULD_REFUSE' : 'REFUSED',
      signed,
      reason: verdict.reason,
      agent: verdict.agent,
      method: request.method,
      path: pathname,
      pending: Promise.resolve(),
    };
    if (signed || !verdict.ok) {
      options.onDecision?.(decision);
      if (options.report) decision.pending = report(decision);
    }
    return decision;
  }

  return { check };
}
