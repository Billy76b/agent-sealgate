/**
 * Sites that run the gate package and report to their owner's dashboard. A
 * report key can only add visit rows to its own site. What a site reports is
 * its own claim: the agent's name is looked up here, never taken from it.
 */
import crypto from 'crypto';
import { controlPrisma } from '../config/controlPlane';
import { AppError } from '../middleware/errorHandler';
import { ErrorCode } from '../types';
import { DOMAIN_STALE_MS } from '../utils/ownerDomain';

export const MAX_SITES = 20;
export const MAX_BATCH = 50;
export const KEPT_VISITS = 2000;
const SHOWN_VISITS = 100;
const OUTCOMES = ['PASSED', 'REFUSED', 'WOULD_REFUSE'];

const hashKey = (key: string) => crypto.createHash('sha256').update(key).digest('hex');
// eslint-disable-next-line no-control-regex -- stripping control characters is the point
const CONTROL_CHARS = /[\u0000-\u001f\u007f]/g;
const text = (v: unknown, max: number) =>
  String(v ?? '')
    .replace(CONTROL_CHARS, '')
    .slice(0, max);

export const siteService = {
  async create(userId: string, name: unknown) {
    const label = text(name, 100).trim();
    if (!label) throw new AppError(400, 'name is required', ErrorCode.VALIDATION_ERROR);
    if ((await controlPrisma.gateSite.count({ where: { userId } })) >= MAX_SITES) {
      throw new AppError(409, `At most ${MAX_SITES} sites`, ErrorCode.CONFLICT);
    }
    const key = `sgsite_${crypto.randomBytes(24).toString('base64url')}`;
    const site = await controlPrisma.gateSite.create({
      data: { userId, name: label, keyHash: hashKey(key) },
    });
    return { id: site.id, name: site.name, key };
  },

  /** The account's sites and their latest visits. */
  async list(userId: string) {
    const sites = await controlPrisma.gateSite.findMany({
      where: { userId },
      orderBy: { createdAt: 'asc' },
      select: { id: true, name: true, createdAt: true },
    });
    const visits = sites.length
      ? await controlPrisma.gateVisit.findMany({
          where: { siteId: { in: sites.map((s) => s.id) } },
          orderBy: { id: 'desc' },
          take: SHOWN_VISITS,
        })
      : [];
    const ids = [...new Set(visits.map((v) => v.agentId).filter((v): v is string => !!v))];
    const agents = ids.length
      ? await controlPrisma.agent.findMany({
          where: { id: { in: ids } },
          select: { id: true, name: true, domain: true, domainCheckedAt: true },
        })
      : [];
    return {
      sites: sites.map((s) => ({ ...s, createdAt: s.createdAt.toISOString() })),
      visits: visits.map((v) => {
        const agent = agents.find((a) => a.id === v.agentId);
        return {
          siteId: v.siteId,
          at: v.at.toISOString(),
          outcome: v.outcome,
          reason: v.reason,
          method: v.method,
          path: v.path,
          agentName: agent?.name ?? null,
          // Shown only while the DNS check is recent, as on the agent's own record
          agentDomain:
            agent?.domainCheckedAt && Date.now() - agent.domainCheckedAt.getTime() < DOMAIN_STALE_MS
              ? agent.domain
              : null,
        };
      }),
    };
  },

  async remove(userId: string, siteId: string) {
    const { count } = await controlPrisma.gateSite.deleteMany({ where: { id: siteId, userId } });
    if (!count) throw new AppError(404, 'Site not found', ErrorCode.NOT_FOUND);
  },

  /** Store what a site's gate saw. Time is ours, not the site's. */
  async report(key: unknown, visits: unknown): Promise<number> {
    const site =
      typeof key === 'string' && key.startsWith('sgsite_')
        ? await controlPrisma.gateSite.findUnique({ where: { keyHash: hashKey(key) } })
        : null;
    if (!site) throw new AppError(401, 'Unknown site key', ErrorCode.UNAUTHORIZED);
    if (!Array.isArray(visits) || !visits.length || visits.length > MAX_BATCH) {
      throw new AppError(
        400,
        `visits must hold 1 to ${MAX_BATCH} entries`,
        ErrorCode.VALIDATION_ERROR
      );
    }
    const data = visits
      .filter((v) => v && OUTCOMES.includes(v.outcome))
      .map((v) => ({
        siteId: site.id,
        outcome: v.outcome as string,
        reason: text(v.reason, 200),
        method: text(v.method, 10),
        path: text(String(v.path ?? '').split('?')[0], 300),
        agentId: /^agt_[0-9a-f]{24}$/.test(v.agentId) ? (v.agentId as string) : null,
      }));
    await controlPrisma.gateVisit.createMany({ data });
    // Keep the newest rows only, so one busy site can't fill the database
    const [oldest] = await controlPrisma.gateVisit.findMany({
      where: { siteId: site.id },
      orderBy: { id: 'desc' },
      skip: KEPT_VISITS,
      take: 1,
      select: { id: true },
    });
    if (oldest) {
      await controlPrisma.gateVisit.deleteMany({
        where: { siteId: site.id, id: { lte: oldest.id } },
      });
    }
    return data.length;
  },
};
