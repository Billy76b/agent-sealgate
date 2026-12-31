import crypto from 'crypto';
import { controlPrisma } from '../config/controlPlane';
import { getRedis } from '../config/redis';
import { AppError } from '../middleware/errorHandler';
import { ErrorCode } from '../types';
import {
  computeSealHash,
  DEFAULT_CLOCK_SKEW_SECONDS,
  DEFAULT_MAX_AGE_SECONDS,
  decodePublicKey,
  IncomingAgentRequest,
  jwkThumbprint,
  MemoryNonceStore,
  authorityMatches,
  contentHash,
  parseAgentRequest,
  publicJwk,
  registrationMessage,
  resealMessage,
  rotationMessage,
  verifyEd25519,
} from '../utils/agentSignature';
import {
  checkDomain,
  DOMAIN_RECHECK_MS,
  DOMAIN_STALE_MS,
  domainRecord,
  LookupTxt,
  lookupTxt,
  parseDomain,
} from '../utils/ownerDomain';

export const MAX_SEALED_FILES = 50;
/** How long an old key keeps working after a rotation, unless asked otherwise */
export const DEFAULT_KEY_OVERLAP_SECONDS = 24 * 60 * 60;
export const MAX_KEY_OVERLAP_SECONDS = 7 * 24 * 60 * 60;
const NAME_MAX = 100;

export interface SealedFileView {
  artifactId: string;
  contentHash: string;
  /** False once the sealed file was revoked or has expired */
  valid: boolean;
  expiresAt: string | null;
}

export interface AgentKeyView {
  keyid: string;
  publicKey: string;
  /** current: the key the agent signs with now; retiring: still accepted until retiresAt */
  status: 'current' | 'retiring' | 'retired' | 'revoked';
  createdAt: string;
  retiresAt: string | null;
  revokedAt: string | null;
}

export interface AgentView {
  id: string;
  name: string;
  /** A name typed by the account holder; nothing checks it */
  owner: string;
  /** A domain the account holder proved they control with a DNS record, or null */
  verifiedDomain: string | null;
  publicKey: string;
  keyid: string;
  sealHash: string;
  status: 'ACTIVE' | 'REVOKED';
  revokedAt: string | null;
  revokedReason: string | null;
  createdAt: string;
  sealedFiles: SealedFileView[];
  /** Every key the agent has used, newest first */
  keys: AgentKeyView[];
}

export interface AgentVerifyResult {
  valid: boolean;
  error?: string;
  agent?: AgentView;
}

export interface NonceStore {
  checkAndStore(key: string, ttlSeconds: number): Promise<boolean>;
}

const memoryNonces = new MemoryNonceStore();

/** Redis-backed nonce store when REDIS_URL is set, otherwise in memory. */
export const defaultNonceStore: NonceStore = {
  async checkAndStore(key, ttlSeconds) {
    const redis = getRedis();
    if (!redis) return memoryNonces.checkAndStore(key, ttlSeconds);
    const res = await redis.set(`agent-nonce:${key}`, '1', 'EX', ttlSeconds, 'NX');
    return res === 'OK';
  },
};

type AgentRow = NonNullable<Awaited<ReturnType<typeof loadAgent>>>;

const AGENT_INCLUDE = {
  artifacts: {
    include: { artifact: { select: { verified: true, expiresAt: true } } },
    orderBy: { artifactId: 'asc' as const },
  },
  keys: { orderBy: { createdAt: 'desc' as const } },
};

function loadAgent(where: { id: string } | { keyThumbprint: string }) {
  return controlPrisma.agent.findUnique({ where, include: AGENT_INCLUDE });
}

type KeyRow = AgentRow['keys'][number];

function keyStatus(
  agent: { keyThumbprint: string },
  key: KeyRow,
  now: Date
): AgentKeyView['status'] {
  if (key.status === 'REVOKED') return 'revoked';
  if (key.keyThumbprint === agent.keyThumbprint) return 'current';
  return key.retiresAt && key.retiresAt > now ? 'retiring' : 'retired';
}

/** A key that may sign requests right now. */
function keyUsable(agent: { keyThumbprint: string }, key: KeyRow, now: Date): boolean {
  const st = keyStatus(agent, key, now);
  return st === 'current' || st === 'retiring';
}

function toView(agent: AgentRow, now = new Date()): AgentView {
  return {
    id: agent.id,
    name: agent.name,
    owner: agent.owner,
    verifiedDomain:
      agent.domain &&
      agent.domainCheckedAt &&
      now.getTime() - agent.domainCheckedAt.getTime() < DOMAIN_STALE_MS
        ? agent.domain
        : null,
    publicKey: agent.publicKey,
    keyid: agent.keyThumbprint,
    sealHash: agent.sealHash,
    status: agent.status,
    revokedAt: agent.revokedAt ? agent.revokedAt.toISOString() : null,
    revokedReason: agent.revokedReason,
    createdAt: agent.createdAt.toISOString(),
    sealedFiles: agent.artifacts.map((a) => ({
      artifactId: a.artifactId,
      contentHash: a.contentHash,
      valid: a.artifact.verified && (!a.artifact.expiresAt || a.artifact.expiresAt > now),
      expiresAt: a.artifact.expiresAt ? a.artifact.expiresAt.toISOString() : null,
    })),
    keys: agent.keys.map((k) => ({
      keyid: k.keyThumbprint,
      publicKey: k.publicKey,
      status: keyStatus(agent, k, now),
      createdAt: k.createdAt.toISOString(),
      retiresAt: k.retiresAt ? k.retiresAt.toISOString() : null,
      revokedAt: k.revokedAt ? k.revokedAt.toISOString() : null,
    })),
  };
}

function parsePublicKey(value: unknown): string {
  const publicKey = typeof value === 'string' ? value.trim() : '';
  if (!decodePublicKey(publicKey)) {
    throw new AppError(
      400,
      'publicKey must be a base64 raw Ed25519 public key',
      ErrorCode.VALIDATION_ERROR
    );
  }
  return publicKey;
}

async function assertKeyUnused(publicKey: string): Promise<void> {
  const used = await controlPrisma.agentKey.findUnique({ where: { publicKey } });
  if (used) {
    throw new AppError(409, 'This key is already registered to an agent', ErrorCode.CONFLICT);
  }
}

function cleanLabel(value: unknown, field: string): string {
  if (typeof value !== 'string' || value.trim() === '') {
    throw new AppError(400, `${field} is required`, ErrorCode.VALIDATION_ERROR);
  }
  const v = value.trim();
  // eslint-disable-next-line no-control-regex -- rejecting control characters is the point
  if (v.length > NAME_MAX || /[\u0000-\u001f\u007f]/.test(v)) {
    throw new AppError(
      400,
      `${field} must be at most ${NAME_MAX} characters with no control characters`,
      ErrorCode.VALIDATION_ERROR
    );
  }
  return v;
}

/**
 * Resolve the sealed files an agent will run: they must be the caller's own,
 * still valid, and minted with a content hash.
 */
async function resolveSeal(userId: string, artifactIds: unknown) {
  if (!Array.isArray(artifactIds) || artifactIds.length === 0) {
    throw new AppError(
      400,
      'artifactIds must list at least one sealed file',
      ErrorCode.VALIDATION_ERROR
    );
  }
  if (artifactIds.length > MAX_SEALED_FILES) {
    throw new AppError(
      400,
      `At most ${MAX_SEALED_FILES} sealed files per agent`,
      ErrorCode.VALIDATION_ERROR
    );
  }
  if (!artifactIds.every((id) => typeof id === 'string' && id.length > 0 && id.length <= 64)) {
    throw new AppError(400, 'artifactIds must be strings', ErrorCode.VALIDATION_ERROR);
  }
  const ids = artifactIds as string[];
  if (new Set(ids).size !== ids.length) {
    throw new AppError(400, 'artifactIds must not repeat', ErrorCode.VALIDATION_ERROR);
  }

  const rows = await controlPrisma.artifactIndex.findMany({
    where: { id: { in: ids }, userId },
    select: { id: true, contentHash: true, verified: true, expiresAt: true },
  });
  const now = new Date();
  const entries = ids.map((id) => {
    const row = rows.find((r) => r.id === id);
    if (!row) {
      throw new AppError(404, `Sealed file ${id} not found in your account`, ErrorCode.NOT_FOUND);
    }
    if (!row.verified || (row.expiresAt && row.expiresAt <= now)) {
      throw new AppError(409, `Sealed file ${id} is revoked or expired`, ErrorCode.CONFLICT);
    }
    if (!row.contentHash) {
      throw new AppError(
        409,
        `Sealed file ${id} was signed before content hashes were recorded; seal it again`,
        ErrorCode.CONFLICT
      );
    }
    return { artifactId: id, contentHash: row.contentHash };
  });
  return { entries, sealHash: computeSealHash(entries) };
}

export class AgentService {
  constructor(
    private nonces: NonceStore = defaultNonceStore,
    private lookup: LookupTxt = lookupTxt
  ) {}

  /** Ask DNS again when the last check is old; drop a domain whose record is gone. */
  private async refreshDomain(agent: AgentRow, now = new Date()): Promise<AgentRow> {
    if (!agent.domain) return agent;
    const age = now.getTime() - (agent.domainCheckedAt?.getTime() ?? 0);
    if (age < DOMAIN_RECHECK_MS) return agent;
    const found = await checkDomain(this.lookup, agent.userId, agent.domain);
    if (found === 'unknown') return agent;
    const data =
      found === 'published' ? { domainCheckedAt: now } : { domain: null, domainCheckedAt: null };
    await controlPrisma.agent.update({ where: { id: agent.id }, data });
    return { ...agent, ...data };
  }

  /** Show a domain on an agent, once its DNS record names the owner's account. */
  async verifyDomain(userId: string, agentId: string, input: { domain?: unknown }) {
    const agent = await controlPrisma.agent.findUnique({ where: { id: agentId } });
    if (!agent || agent.userId !== userId) {
      throw new AppError(404, 'Agent not found', ErrorCode.NOT_FOUND);
    }
    const domain = parseDomain(input.domain);
    if (!domain) {
      throw new AppError(
        400,
        'domain must be a domain name such as example.com',
        ErrorCode.VALIDATION_ERROR
      );
    }
    if ((await checkDomain(this.lookup, userId, domain)) !== 'published') {
      const { name, value } = domainRecord(userId, domain);
      throw new AppError(
        409,
        `No matching DNS record yet. Add a TXT record named ${name} with the value ${value}, wait a few minutes and send this again.`,
        ErrorCode.CONFLICT
      );
    }
    await controlPrisma.agent.update({
      where: { id: agentId },
      data: { domain, domainCheckedAt: new Date() },
    });
    return toView((await loadAgent({ id: agentId })) as AgentRow);
  }

  /** Stop showing a domain on an agent. */
  async removeDomain(userId: string, agentId: string) {
    const agent = await controlPrisma.agent.findUnique({ where: { id: agentId } });
    if (!agent || agent.userId !== userId) {
      throw new AppError(404, 'Agent not found', ErrorCode.NOT_FOUND);
    }
    await controlPrisma.agent.update({
      where: { id: agentId },
      data: { domain: null, domainCheckedAt: null },
    });
    return toView((await loadAgent({ id: agentId })) as AgentRow);
  }

  /** Register an agent: its own key, a named owner and the sealed files it runs. */
  async register(
    userId: string,
    input: {
      name?: unknown;
      owner?: unknown;
      publicKey?: unknown;
      artifactIds?: unknown;
      proof?: unknown;
    }
  ): Promise<AgentView> {
    const name = cleanLabel(input.name, 'name');
    const owner = cleanLabel(input.owner, 'owner');
    const publicKey = parsePublicKey(input.publicKey);
    const { entries, sealHash } = await resolveSeal(userId, input.artifactIds);

    const proof = typeof input.proof === 'string' ? input.proof : '';
    if (
      !verifyEd25519(publicKey, registrationMessage({ publicKey, owner, name, sealHash }), proof)
    ) {
      throw new AppError(
        400,
        'proof must be the agent key’s signature over the registration message',
        ErrorCode.VALIDATION_ERROR
      );
    }

    const keyThumbprint = jwkThumbprint(publicKey) as string;
    await assertKeyUnused(publicKey);

    const id = `agt_${crypto.randomBytes(12).toString('hex')}`;
    await controlPrisma.agent.create({
      data: {
        id,
        userId,
        owner,
        name,
        publicKey,
        keyThumbprint,
        sealHash,
        artifacts: { create: entries },
        keys: { create: { keyThumbprint, publicKey } },
      },
    });
    return toView((await loadAgent({ id })) as AgentRow);
  }

  /**
   * Switch an agent to a new key. The new key signs the rotation message to
   * prove it is held. The old key keeps working for overlapSeconds (default a
   * day, 0 for at once) so running copies can switch over; after a theft, use
   * 0 or revoke the old key.
   */
  async rotateKey(
    userId: string,
    agentId: string,
    input: { publicKey?: unknown; proof?: unknown; overlapSeconds?: unknown }
  ): Promise<AgentView> {
    const agent = await controlPrisma.agent.findUnique({ where: { id: agentId } });
    if (!agent || agent.userId !== userId) {
      throw new AppError(404, 'Agent not found', ErrorCode.NOT_FOUND);
    }
    if (agent.status !== 'ACTIVE') {
      throw new AppError(409, 'Agent is revoked', ErrorCode.CONFLICT);
    }
    const publicKey = parsePublicKey(input.publicKey);
    let overlap = DEFAULT_KEY_OVERLAP_SECONDS;
    if (input.overlapSeconds !== undefined) {
      const n = input.overlapSeconds;
      if (typeof n !== 'number' || !Number.isInteger(n) || n < 0 || n > MAX_KEY_OVERLAP_SECONDS) {
        throw new AppError(
          400,
          `overlapSeconds must be a whole number from 0 to ${MAX_KEY_OVERLAP_SECONDS}`,
          ErrorCode.VALIDATION_ERROR
        );
      }
      overlap = n;
    }
    const proof = typeof input.proof === 'string' ? input.proof : '';
    if (!verifyEd25519(publicKey, rotationMessage(agentId, publicKey, agent.sealHash), proof)) {
      throw new AppError(
        400,
        'proof must be the new key’s signature over the rotation message',
        ErrorCode.VALIDATION_ERROR
      );
    }
    await assertKeyUnused(publicKey);

    const keyThumbprint = jwkThumbprint(publicKey) as string;
    const now = new Date();
    const retiresAt = new Date(now.getTime() + overlap * 1000);
    await controlPrisma.$transaction([
      // Older keys still in their window keep the earlier end; none is extended
      controlPrisma.agentKey.updateMany({
        where: {
          agentId,
          status: 'ACTIVE',
          OR: [{ retiresAt: null }, { retiresAt: { gt: retiresAt } }],
        },
        data: { retiresAt },
      }),
      controlPrisma.agentKey.create({ data: { keyThumbprint, publicKey, agentId } }),
      controlPrisma.agent.update({ where: { id: agentId }, data: { publicKey, keyThumbprint } }),
    ]);
    return toView((await loadAgent({ id: agentId })) as AgentRow);
  }

  /**
   * Revoke one of an agent's older keys at once (for example a stolen one).
   * The current key can't be revoked this way: rotate first, or revoke the agent.
   */
  async revokeKey(
    agentId: string,
    keyid: string,
    by: { userId?: string; asAdmin?: boolean },
    reason?: unknown
  ): Promise<{ agent: AgentView; ownerId: string }> {
    const agent = await controlPrisma.agent.findUnique({ where: { id: agentId } });
    if (!agent || (!by.asAdmin && agent.userId !== by.userId)) {
      throw new AppError(404, 'Agent not found', ErrorCode.NOT_FOUND);
    }
    const key = await controlPrisma.agentKey.findUnique({ where: { keyThumbprint: keyid } });
    if (!key || key.agentId !== agentId) {
      throw new AppError(404, 'Key not found on this agent', ErrorCode.NOT_FOUND);
    }
    if (key.keyThumbprint === agent.keyThumbprint) {
      throw new AppError(
        409,
        'This is the agent’s current key. Rotate to a new key first, or revoke the whole agent.',
        ErrorCode.CONFLICT
      );
    }
    if (key.status === 'ACTIVE') {
      const why =
        typeof reason === 'string' && reason.trim() !== '' ? reason.trim().slice(0, 500) : null;
      await controlPrisma.agentKey.update({
        where: { keyThumbprint: keyid },
        data: { status: 'REVOKED', revokedAt: new Date(), revokedReason: why },
      });
    }
    return { agent: toView((await loadAgent({ id: agentId })) as AgentRow), ownerId: agent.userId };
  }

  /**
   * Everything a verifier that pins agents offline needs to stop trusting:
   * revoked agents, and keys that were revoked or rotated out.
   */
  async revocations(now = new Date()) {
    const [agents, keys, files, active] = await Promise.all([
      controlPrisma.agent.findMany({
        where: { status: 'REVOKED' },
        select: { id: true, revokedAt: true },
        orderBy: { revokedAt: 'desc' },
      }),
      controlPrisma.agentKey.findMany({
        where: { OR: [{ status: 'REVOKED' }, { retiresAt: { lte: now } }] },
        select: {
          keyThumbprint: true,
          agentId: true,
          status: true,
          retiresAt: true,
          revokedAt: true,
        },
      }),
      controlPrisma.artifactIndex.findMany({
        where: { agents: { some: {} }, OR: [{ verified: false }, { expiresAt: { lte: now } }] },
        select: { id: true, expiresAt: true },
      }),
      controlPrisma.agent.findMany({
        where: { status: 'ACTIVE' },
        select: { id: true, sealHash: true },
      }),
    ]);
    return {
      // Sealed files that no longer pass, and each active agent's current seal.
      // Seals are hashed with the agent ID, so only someone who already knows an
      // agent can find its entry: the list doesn't reveal who is registered.
      files: files.map((f) => ({
        artifactId: f.id,
        at: f.expiresAt && f.expiresAt <= now ? f.expiresAt.toISOString() : null,
      })),
      seals: active.map((a) => ({
        agent: contentHash(a.id),
        seal: contentHash(`${a.id}:${a.sealHash}`),
      })),
      generatedAt: now.toISOString(),
      agents: agents.map((a) => ({ id: a.id, revokedAt: a.revokedAt?.toISOString() ?? null })),
      keys: keys.map((k) => ({
        keyid: k.keyThumbprint,
        agentId: k.agentId,
        reason: k.status === 'REVOKED' ? 'revoked' : 'retired',
        at: (k.status === 'REVOKED' ? k.revokedAt : k.retiresAt)?.toISOString() ?? null,
      })),
    };
  }

  /** Replace the sealed files an agent runs. The agent key must sign the new seal. */
  async reseal(userId: string, agentId: string, input: { artifactIds?: unknown; proof?: unknown }) {
    const agent = await controlPrisma.agent.findUnique({ where: { id: agentId } });
    if (!agent || agent.userId !== userId) {
      throw new AppError(404, 'Agent not found', ErrorCode.NOT_FOUND);
    }
    if (agent.status !== 'ACTIVE') {
      throw new AppError(409, 'Agent is revoked', ErrorCode.CONFLICT);
    }
    const { entries, sealHash } = await resolveSeal(userId, input.artifactIds);
    const proof = typeof input.proof === 'string' ? input.proof : '';
    if (!verifyEd25519(agent.publicKey, resealMessage(agentId, sealHash), proof)) {
      throw new AppError(
        400,
        'proof must be the agent key’s signature over the reseal message',
        ErrorCode.VALIDATION_ERROR
      );
    }
    await controlPrisma.$transaction([
      controlPrisma.agentArtifact.deleteMany({ where: { agentId } }),
      controlPrisma.agent.update({
        where: { id: agentId },
        data: { sealHash, artifacts: { create: entries } },
      }),
    ]);
    return toView((await loadAgent({ id: agentId })) as AgentRow);
  }

  /** Revoke an agent. Owner-only unless asAdmin. Revocation is permanent. */
  async revoke(agentId: string, by: { userId?: string; asAdmin?: boolean }, reason?: unknown) {
    const agent = await controlPrisma.agent.findUnique({ where: { id: agentId } });
    if (!agent || (!by.asAdmin && agent.userId !== by.userId)) {
      throw new AppError(404, 'Agent not found', ErrorCode.NOT_FOUND);
    }
    const why =
      typeof reason === 'string' && reason.trim() !== '' ? reason.trim().slice(0, 500) : null;
    if (agent.status === 'ACTIVE') {
      await controlPrisma.agent.update({
        where: { id: agentId },
        data: { status: 'REVOKED', revokedAt: new Date(), revokedReason: why },
      });
    }
    return { agent: toView((await loadAgent({ id: agentId })) as AgentRow), ownerId: agent.userId };
  }

  async get(agentId: string): Promise<AgentView | null> {
    const agent = await loadAgent({ id: agentId });
    return agent ? toView(await this.refreshDomain(agent)) : null;
  }

  async list(userId: string): Promise<AgentView[]> {
    const rows = await controlPrisma.agent.findMany({
      where: { userId },
      orderBy: { createdAt: 'desc' },
      include: AGENT_INCLUDE,
    });
    return Promise.all(rows.map(async (r) => toView(await this.refreshDomain(r))));
  }

  /** The agent's key directory (a JWKS), or null when it is unknown or revoked. */
  async directory(agentId: string, now = new Date()) {
    const agent = await loadAgent({ id: agentId });
    if (!agent || agent.status !== 'ACTIVE') return null;
    return {
      keys: agent.keys.filter((k) => keyUsable(agent, k, now)).map((k) => publicJwk(k.publicKey)),
    };
  }

  /**
   * Check that a request was signed by a registered, unrevoked agent whose
   * sealed instruction files are unchanged and still valid.
   */
  async verifyRequest(
    req: IncomingAgentRequest,
    options: { now?: number; maxAgeSeconds?: number; expectedAuthority?: string | string[] } = {}
  ): Promise<AgentVerifyResult> {
    const maxAge = options.maxAgeSeconds ?? DEFAULT_MAX_AGE_SECONDS;
    const parsed = parseAgentRequest(req, { now: options.now, maxAgeSeconds: maxAge });
    if (!parsed.ok) return { valid: false, error: parsed.error };
    const sig = parsed.value;
    if (
      options.expectedAuthority !== undefined &&
      !authorityMatches(req.url, options.expectedAuthority)
    ) {
      return { valid: false, error: 'Request was signed for a different host' };
    }

    const key = await controlPrisma.agentKey.findUnique({
      where: { keyThumbprint: sig.keyid },
      select: { agentId: true },
    });
    const agent = key ? await loadAgent({ id: key.agentId }) : null;
    if (!agent) return { valid: false, error: 'Unknown agent key' };

    let directoryPath: string;
    try {
      directoryPath = new URL(sig.signatureAgent).pathname;
    } catch {
      return { valid: false, error: 'Signature-Agent is not a URL' };
    }
    if (directoryPath !== `/api/agents/${agent.id}/directory`) {
      return { valid: false, error: 'Signature-Agent does not name this agent' };
    }

    const now = new Date(options.now ?? Date.now());
    const view = toView(agent, now);
    if (agent.status !== 'ACTIVE') return { valid: false, error: 'Agent is revoked', agent: view };
    const signingKey = agent.keys.find((k) => k.keyThumbprint === sig.keyid) as KeyRow;
    const st = keyStatus(agent, signingKey, now);
    if (st === 'revoked') return { valid: false, error: 'Agent key is revoked', agent: view };
    if (st === 'retired') {
      return { valid: false, error: 'Agent key was rotated out', agent: view };
    }
    if (!verifyEd25519(signingKey.publicKey, sig.signatureBase, sig.signature)) {
      return { valid: false, error: 'Signature does not verify' };
    }
    if (sig.sealHash !== agent.sealHash) {
      return {
        valid: false,
        error: 'Agent-Seal does not match: an instruction file changed since the agent was sealed',
        agent: view,
      };
    }
    const bad = view.sealedFiles.find((f) => !f.valid);
    if (bad) {
      return {
        valid: false,
        error: `Sealed file ${bad.artifactId} is revoked or expired`,
        agent: view,
      };
    }
    const fresh = await this.nonces.checkAndStore(
      `${sig.keyid}:${sig.nonce}`,
      maxAge + DEFAULT_CLOCK_SKEW_SECONDS * 2
    );
    if (!fresh) return { valid: false, error: 'Nonce was already used (replay)' };

    // Only a request that passed everything else is worth a DNS lookup
    return { valid: true, agent: toView(await this.refreshDomain(agent, now), now) };
  }
}

export const agentService = new AgentService();
