import crypto from 'crypto';

/**
 * Agent identity protocol, server side.
 *
 * An agent identity binds three things together:
 *   1. the agent's own Ed25519 key (the server never sees the private key),
 *   2. a named owner (and the Agent Sealgate account that registered it),
 *   3. the seal: a SHA-256 over the sealed instruction files the agent runs.
 *
 * Every request the agent signs carries the seal it computed from the files it
 * actually loaded, in the `Agent-Seal` header, and that header is covered by
 * the signature. If any instruction file changes, the agent's seal changes, no
 * longer matches the registered one, and the agent is not recognised.
 *
 * Request signatures follow the IETF Web Bot Auth protocol
 * (draft-ietf-webbotauth-httpsig-protocol-01, built on RFC 9421 HTTP Message
 * Signatures): tag="web-bot-auth", keyid is the RFC 8037 JWK SHA-256
 * thumbprint of the agent's Ed25519 key, and a Signature-Agent dictionary
 * header points at the agent's key directory (a JWKS) on the Agent Sealgate server.
 * Agent Sealgate's profile is stricter than the draft: it also requires a nonce,
 * covers @method, @path, @query, Content-Digest and the Agent-Seal header,
 * and limits a signature's lifetime to five minutes by default.
 *
 * packages/agent-sealgate-verify/index.js implements the same protocol for the
 * agent side and for third-party verifiers. Tests sign with the library and
 * verify here, so the two cannot drift apart silently.
 */

export const SEAL_PREFIX = 'sealgate-seal-v1';
export const REGISTER_PREFIX = 'sealgate-agent-register-v1';
export const RESEAL_PREFIX = 'sealgate-agent-reseal-v1';
export const ROTATE_PREFIX = 'sealgate-agent-rotate-v1';
export const SIGNATURE_TAG = 'web-bot-auth';
export const SIGNATURE_AGENT_HEADER = 'signature-agent';
export const DIRECTORY_MEDIA_TYPE = 'application/http-message-signatures-directory+json';
export const SEAL_HEADER = 'agent-seal';
export const DEFAULT_MAX_AGE_SECONDS = 300;
export const DEFAULT_CLOCK_SKEW_SECONDS = 30;

const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const HEX64 = /^[0-9a-f]{64}$/;

export interface SealEntry {
  artifactId: string;
  contentHash: string;
}

/** SHA-256 hex of the exact UTF-8 bytes of a sealed file. No normalisation. */
export function contentHash(content: string | Buffer): string {
  return crypto.createHash('sha256').update(content).digest('hex');
}

/**
 * The seal over a set of sealed files: SHA-256 of a canonical text listing
 * each (artifactId, contentHash) pair, sorted by artifactId.
 */
export function computeSealHash(entries: SealEntry[]): string {
  if (entries.length === 0) throw new Error('A seal needs at least one sealed file');
  const seen = new Set<string>();
  for (const e of entries) {
    if (seen.has(e.artifactId)) throw new Error(`Duplicate artifact in seal: ${e.artifactId}`);
    seen.add(e.artifactId);
    if (!HEX64.test(e.contentHash)) throw new Error(`Bad content hash for ${e.artifactId}`);
  }
  const sorted = [...entries].sort((a, b) => (a.artifactId < b.artifactId ? -1 : 1));
  const text =
    SEAL_PREFIX + '\n' + sorted.map((e) => `${e.artifactId} ${e.contentHash}\n`).join('');
  return contentHash(text);
}

/** Message the agent key signs to prove it holds the key at registration. */
export function registrationMessage(p: {
  publicKey: string;
  owner: string;
  name: string;
  sealHash: string;
}): string {
  return [REGISTER_PREFIX, p.publicKey, p.owner, p.name, p.sealHash].join('\n');
}

/** Message the agent key signs to accept a new set of sealed files. */
export function resealMessage(agentId: string, sealHash: string): string {
  return [RESEAL_PREFIX, agentId, sealHash].join('\n');
}

/** What a new agent key signs to prove it is held by whoever rotates to it. */
export function rotationMessage(agentId: string, publicKey: string, sealHash: string): string {
  return [ROTATE_PREFIX, agentId, publicKey, sealHash].join('\n');
}

/** Decode a base64 raw Ed25519 public key, or null if it is not 32 bytes. */
export function decodePublicKey(publicKey: string): Buffer | null {
  if (typeof publicKey !== 'string' || !/^[A-Za-z0-9+/]+={0,2}$/.test(publicKey)) return null;
  const raw = Buffer.from(publicKey, 'base64');
  return raw.length === 32 ? raw : null;
}

/** RFC 8037 (Appendix A.3) JWK SHA-256 thumbprint of a raw Ed25519 public key. */
export function jwkThumbprint(publicKey: string): string | null {
  const raw = decodePublicKey(publicKey);
  if (!raw) return null;
  const json = `{"crv":"Ed25519","kty":"OKP","x":"${raw.toString('base64url')}"}`;
  return crypto.createHash('sha256').update(json).digest('base64url');
}

/** The public JWK for an agent key, as served in its key directory. */
export function publicJwk(
  publicKey: string
): { kty: 'OKP'; crv: 'Ed25519'; x: string; kid: string } | null {
  const raw = decodePublicKey(publicKey);
  const kid = jwkThumbprint(publicKey);
  if (!raw || !kid) return null;
  return { kty: 'OKP', crv: 'Ed25519', x: raw.toString('base64url'), kid };
}

/** Verify an Ed25519 signature (base64) over a message with a raw base64 key. */
export function verifyEd25519(
  publicKey: string,
  message: string | Buffer,
  signature: string
): boolean {
  const raw = decodePublicKey(publicKey);
  if (!raw) return false;
  try {
    const key = crypto.createPublicKey({
      key: Buffer.concat([ED25519_SPKI_PREFIX, raw]),
      format: 'der',
      type: 'spki',
    });
    const sig = Buffer.from(signature, 'base64');
    if (sig.length !== 64) return false;
    return crypto.verify(
      null,
      Buffer.isBuffer(message) ? message : Buffer.from(message, 'utf8'),
      key,
      sig
    );
  } catch {
    return false;
  }
}

// ─── HTTP message signatures ────────────────────────────────────────────────

export interface IncomingAgentRequest {
  method: string;
  /** Absolute URL the request was sent to, e.g. https://api.example.com/v1/x?y=1 */
  url: string;
  /** Header names are matched case-insensitively. */
  headers: Record<string, string | string[] | undefined>;
  /** Raw request body exactly as sent. */
  body?: string | Buffer;
}

export interface ParsedAgentSignature {
  /** JWK thumbprint of the signing key */
  keyid: string;
  /** The Signature-Agent URL for this signature (the agent's key directory) */
  signatureAgent: string;
  nonce: string;
  sealHash: string;
  created: number;
  expires: number;
  signatureBase: string;
  signature: string;
}

export type ParseResult = { ok: true; value: ParsedAgentSignature } | { ok: false; error: string };

function header(headers: IncomingAgentRequest['headers'], name: string): string | undefined {
  const want = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === want) return Array.isArray(v) ? v.join(', ') : v;
  }
  return undefined;
}

/** Split a structured-field dictionary on top-level commas. */
function splitMembers(value: string): string[] {
  const out: string[] = [];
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

interface Component {
  name: string;
  key?: string;
}

interface InputMember {
  label: string;
  raw: string;
  components: Component[];
  params: Record<string, string | number>;
}

function parseInputMember(member: string): InputMember | null {
  const m = /^([a-z][a-z0-9_-]*)=(\((.*?)\)(.*))$/.exec(member);
  if (!m) return null;
  const [, label, raw, inner, paramText] = m;
  const components: Component[] = [];
  const itemRe = /"([^"\\]*)"(?:;key="([^"\\]*)")?/g;
  const innerTrimmed = inner.trim();
  let consumed = '';
  let im: RegExpExecArray | null;
  while ((im = itemRe.exec(innerTrimmed)) !== null) {
    components.push(im[2] !== undefined ? { name: im[1], key: im[2] } : { name: im[1] });
    consumed += im[0];
  }
  if (consumed !== innerTrimmed.replace(/\s+/g, '')) return null;
  const params: Record<string, string | number> = {};
  const paramRe = /;([a-z][a-z0-9_-]*)=("((?:[^"\\]|\\.)*)"|-?\d+)/g;
  let rest = paramText;
  let pm: RegExpExecArray | null;
  let seenText = '';
  while ((pm = paramRe.exec(paramText)) !== null) {
    params[pm[1]] = pm[3] !== undefined ? pm[3] : Number(pm[2]);
    seenText += pm[0];
  }
  rest = rest.replace(/\s+/g, '');
  if (seenText !== rest) return null;
  return { label, raw, components, params };
}

/** Parse a dictionary whose members are String items: label="value". */
export function parseStringDictionary(value: string): Map<string, string> {
  const out = new Map<string, string>();
  for (const member of splitMembers(value)) {
    const m = /^([a-z][a-z0-9_-]*)="((?:[^"\\]|\\.)*)"$/.exec(member);
    if (m) out.set(m[1], m[2].replace(/\\(.)/g, '$1'));
  }
  return out;
}

function parseSignatureHeader(value: string): Map<string, string> {
  const out = new Map<string, string>();
  for (const member of splitMembers(value)) {
    const m = /^([a-z][a-z0-9_-]*)=:([A-Za-z0-9+/=]+):$/.exec(member);
    if (m) out.set(m[1], m[2]);
  }
  return out;
}

/** Value of a derived or header component, or null if it cannot be produced. */
function componentValue(c: Component, url: URL, req: IncomingAgentRequest): string | null {
  const name = c.name;
  if (c.key !== undefined) {
    if (name.startsWith('@')) return null;
    const v = header(req.headers, name);
    if (v === undefined) return null;
    const member = parseStringDictionary(v).get(c.key);
    return member === undefined ? null : JSON.stringify(member);
  }
  switch (name) {
    case '@method':
      return req.method.toUpperCase();
    case '@authority':
      return url.host.toLowerCase();
    case '@path':
      return url.pathname;
    case '@query':
      return url.search === '' ? '?' : url.search;
    default: {
      if (name.startsWith('@')) return null;
      const v = header(req.headers, name);
      return v === undefined ? null : v.trim();
    }
  }
}

/** Build the RFC 9421 signature base for the given components and params. */
export function buildSignatureBase(
  req: IncomingAgentRequest,
  components: Component[],
  signatureParams: string
): string | null {
  let url: URL;
  try {
    url = new URL(req.url);
  } catch {
    return null;
  }
  const lines: string[] = [];
  for (const c of components) {
    const v = componentValue(c, url, req);
    if (v === null) return null;
    const id = c.key !== undefined ? `"${c.name}";key="${c.key}"` : `"${c.name}"`;
    lines.push(`${id}: ${v}`);
  }
  lines.push(`"@signature-params": ${signatureParams}`);
  return lines.join('\n');
}

function bodyBytes(body: IncomingAgentRequest['body']): Buffer {
  if (body === undefined) return Buffer.alloc(0);
  return Buffer.isBuffer(body) ? body : Buffer.from(body, 'utf8');
}

/** Check a Content-Digest header (sha-256) against the raw body. */
export function contentDigestMatches(
  headerValue: string,
  body: IncomingAgentRequest['body']
): boolean {
  const digests = parseSignatureHeader(headerValue);
  const expected = digests.get('sha-256');
  if (!expected) return false;
  const actual = crypto.createHash('sha256').update(bodyBytes(body)).digest('base64');
  const a = Buffer.from(expected);
  const b = Buffer.from(actual);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

/**
 * Parse and check everything about a signed agent request that does not need
 * the agent's record: the headers are present and well formed, the signature
 * covers the components it must, it is fresh, and the body matches its digest.
 * The caller then looks up the agent and checks key, status, seal and nonce.
 */
export function parseAgentRequest(
  req: IncomingAgentRequest,
  options: { now?: number; maxAgeSeconds?: number; clockSkewSeconds?: number } = {}
): ParseResult {
  const now = Math.floor((options.now ?? Date.now()) / 1000);
  const maxAge = options.maxAgeSeconds ?? DEFAULT_MAX_AGE_SECONDS;
  const skew = options.clockSkewSeconds ?? DEFAULT_CLOCK_SKEW_SECONDS;

  const inputHeader = header(req.headers, 'signature-input');
  const sigHeader = header(req.headers, 'signature');
  if (!inputHeader || !sigHeader) return { ok: false, error: 'Request is not signed' };

  const members = splitMembers(inputHeader)
    .map(parseInputMember)
    .filter((m): m is InputMember => m !== null && m.params.tag === SIGNATURE_TAG);
  if (members.length !== 1) {
    return { ok: false, error: 'Expected exactly one web-bot-auth signature' };
  }
  const input = members[0];
  const signature = parseSignatureHeader(sigHeader).get(input.label);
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

  let url: URL;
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
    if (!digest || !contentDigestMatches(digest, body)) {
      return { ok: false, error: 'Body does not match Content-Digest' };
    }
  }

  const sealHash = (header(req.headers, SEAL_HEADER) ?? '').trim();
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

// ─── Replay protection ──────────────────────────────────────────────────────

/** Remembers nonces until their signature has expired. Single instance only. */
export class MemoryNonceStore {
  private seen = new Map<string, number>();

  /** Returns true if the nonce is new (and records it), false if it was used. */
  async checkAndStore(key: string, ttlSeconds: number): Promise<boolean> {
    const now = Date.now();
    if (this.seen.size > 10_000) {
      for (const [k, exp] of this.seen) if (exp <= now) this.seen.delete(k);
    }
    const exp = this.seen.get(key);
    if (exp !== undefined && exp > now) return false;
    this.seen.set(key, now + ttlSeconds * 1000);
    return true;
  }
}

/** True when the URL's host is one of the hosts the verifier expects. */
export function authorityMatches(url: string, expected: string | string[]): boolean {
  let target: URL;
  try {
    target = new URL(url);
  } catch {
    return false;
  }
  return ([] as string[]).concat(expected).some((e) => {
    try {
      return new URL(e.includes('://') ? e : `${target.protocol}//${e}`).host === target.host;
    } catch {
      return false;
    }
  });
}
