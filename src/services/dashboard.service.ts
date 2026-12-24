import { AuditAction, GateOutcome, Prisma } from '@prisma/client';
import { controlPrisma as prisma } from '../config/controlPlane';
import { isRedisConfigured } from '../config/redis';
import { agentService, AgentView } from './agent.service';
import { modeFromEnv } from './botGate.service';
import { gateLogDays } from './gateLog.service';

const HOUR_MS = 3_600_000;
const DAY_MS = 24 * HOUR_MS;
/** Warn this long before a sealed file runs out */
export const EXPIRY_WARNING_DAYS = 14;
export const PAGE_SIZE = 50;

export const RANGES = { '24h': 24, '7d': 7 * 24, '30d': 30 * 24 } as const;
export type Range = keyof typeof RANGES;

export interface AgentIssue {
  level: 'refused' | 'soon';
  message: string;
}

export interface DashboardAgent extends Omit<AgentView, 'sealedFiles'> {
  /** good; soon: a file expires shortly; refused: this server turns it away; revoked */
  health: 'good' | 'soon' | 'refused' | 'revoked';
  issues: AgentIssue[];
  sealedFiles: (AgentView['sealedFiles'][number] & {
    type: string;
    platform: string;
    sealedAt: string;
    expiresAt: string | null;
  })[];
  /** From the gate log, so within its retention time */
  lastPassedAt: string | null;
  lastRefusedAt: string | null;
}

/**
 * Accounts that run this server and may see everything its gate decided.
 * Listed by account ID, not email: anyone can register an unused email.
 */
export function isOperator(userId: string): boolean {
  return (process.env.DASHBOARD_OPERATOR_IDS ?? '')
    .split(',')
    .map((s) => s.trim())
    .includes(userId);
}

const iso = (d: Date | null | undefined) => (d ? d.toISOString() : null);

/** Why this server would turn the agent away now, or soon. */
export function agentHealth(
  agent: Pick<AgentView, 'status'>,
  files: { valid: boolean; expiresAt: string | null }[],
  now: Date
): Pick<DashboardAgent, 'health' | 'issues'> {
  if (agent.status !== 'ACTIVE') return { health: 'revoked', issues: [] };
  const expired = files.filter((f) => f.expiresAt && new Date(f.expiresAt) <= now).length;
  const revoked = files.filter((f) => !f.valid).length - expired;
  const issues: AgentIssue[] = [];
  const count = (n: number) => (n === 1 ? 'A sealed file' : `${n} sealed files`);
  if (revoked > 0) {
    issues.push({
      level: 'refused',
      message: `${count(revoked)} ${revoked === 1 ? 'was' : 'were'} revoked, so this agent is refused.`,
    });
  }
  if (expired > 0) {
    issues.push({
      level: 'refused',
      message: `${count(expired)} expired, so this agent is refused.`,
    });
  }
  const soon = files
    .filter((f) => f.valid && f.expiresAt)
    .map((f) => new Date(f.expiresAt as string).getTime() - now.getTime())
    .filter((left) => left <= EXPIRY_WARNING_DAYS * DAY_MS);
  if (soon.length > 0) {
    const days = Math.ceil(Math.min(...soon) / DAY_MS);
    issues.push({
      level: 'soon',
      message: `${count(soon.length)} ${soon.length === 1 ? 'expires' : 'expire'} within ${days} ${days === 1 ? 'day' : 'days'}. Seal it again before then.`,
    });
  }
  const health = issues.some((i) => i.level === 'refused')
    ? 'refused'
    : soon.length
      ? 'soon'
      : 'good';
  return { health, issues };
}

export class DashboardService {
  async agents(userId: string, now = new Date()): Promise<DashboardAgent[]> {
    const agents = await agentService.list(userId);
    if (agents.length === 0) return [];
    const [files, seen] = await Promise.all([
      prisma.artifactIndex.findMany({
        where: {
          userId,
          id: { in: agents.flatMap((a) => a.sealedFiles.map((f) => f.artifactId)) },
        },
        select: { id: true, type: true, platform: true, createdAt: true, expiresAt: true },
      }),
      prisma.gateEvent.groupBy({
        by: ['agentId', 'outcome'],
        where: { agentId: { in: agents.map((a) => a.id) } },
        _max: { lastAt: true },
      }),
    ]);
    const byId = new Map(files.map((f) => [f.id, f]));
    const last = (id: string, passed: boolean) =>
      iso(
        seen
          .filter((s) => s.agentId === id && (s.outcome === GateOutcome.PASSED) === passed)
          .map((s) => s._max.lastAt)
          .reduce((a, b) => (!a || (b && b > a) ? b : a), null as Date | null)
      );
    return agents.map((a) => {
      const sealedFiles = a.sealedFiles.map((f) => {
        const file = byId.get(f.artifactId);
        return {
          ...f,
          type: file?.type ?? '',
          platform: file?.platform ?? '',
          sealedAt: iso(file?.createdAt) ?? '',
          expiresAt: iso(file?.expiresAt),
        };
      });
      return {
        ...a,
        sealedFiles,
        ...agentHealth(a, sealedFiles, now),
        lastPassedAt: last(a.id, true),
        lastRefusedAt: last(a.id, false),
      };
    });
  }

  /** The rows this account may see: everything for an operator, else its own agents'. */
  private async gateScope(userId: string): Promise<Prisma.GateEventWhereInput> {
    if (isOperator(userId)) return {};
    const own = await prisma.agent.findMany({ where: { userId }, select: { id: true } });
    return { agentId: { in: own.map((a) => a.id) } };
  }

  /** What the gate decided: hourly totals, reasons and the latest entries. */
  async gate(
    userId: string,
    opts: { range: Range; outcome?: 'passed' | 'refused'; after?: string },
    now = new Date()
  ) {
    const operator = isOperator(userId);
    const scope = await this.gateScope(userId);
    const from = new Date(
      Math.floor(now.getTime() / HOUR_MS) * HOUR_MS - (RANGES[opts.range] - 1) * HOUR_MS
    );
    const where: Prisma.GateEventWhereInput = { ...scope, hour: { gte: from } };
    const listed: Prisma.GateEventWhereInput = opts.outcome
      ? {
          ...where,
          outcome: opts.outcome === 'passed' ? GateOutcome.PASSED : { not: GateOutcome.PASSED },
        }
      : where;

    const [hours, reasons, rows] = await Promise.all([
      prisma.gateEvent.groupBy({ by: ['hour', 'outcome'], where, _sum: { count: true } }),
      prisma.gateEvent.groupBy({ by: ['outcome', 'reason'], where, _sum: { count: true } }),
      prisma.gateEvent.findMany({
        where: listed,
        orderBy: [{ lastAt: 'desc' }, { id: 'desc' }],
        take: PAGE_SIZE + 1,
        ...(opts.after ? { cursor: { id: opts.after }, skip: 1 } : {}),
      }),
    ]);
    const names = await this.agentNames(userId, operator, rows);

    const series = new Map<string, { hour: string; passed: number; refused: number }>();
    for (const h of hours) {
      const hour = h.hour.toISOString();
      const point = series.get(hour) ?? { hour, passed: 0, refused: 0 };
      point[h.outcome === GateOutcome.PASSED ? 'passed' : 'refused'] += h._sum.count ?? 0;
      series.set(hour, point);
    }
    const points = [...series.values()].sort((a, b) => a.hour.localeCompare(b.hour));
    const sum = (k: 'passed' | 'refused') => points.reduce((n, p) => n + p[k], 0);

    return {
      scope: operator ? ('server' as const) : ('own' as const),
      mode: modeFromEnv(),
      keptDays: gateLogDays(),
      from: from.toISOString(),
      totals: { passed: sum('passed'), refused: sum('refused') },
      hours: points,
      reasons: reasons
        .map((r) => ({
          passed: r.outcome === GateOutcome.PASSED,
          reason: r.reason,
          count: r._sum.count ?? 0,
        }))
        .sort((a, b) => b.count - a.count),
      entries: rows.slice(0, PAGE_SIZE).map((e) => ({
        id: e.id,
        source: e.source,
        outcome: e.outcome,
        reason: e.reason,
        detail: e.detail,
        agentId: e.agentId,
        agentName: e.agentId ? (names.get(e.agentId) ?? null) : null,
        bot: e.bot,
        method: e.method,
        path: e.path,
        ipAddress: e.ipAddress,
        userAgent: e.userAgent,
        count: e.count,
        lastAt: e.lastAt.toISOString(),
      })),
      more: rows.length > PAGE_SIZE,
      // Facts about the server are the operator's business only
      server: operator ? { replayStore: isRedisConfigured() ? 'redis' : 'memory' } : null,
    };
  }

  private async agentNames(
    userId: string,
    operator: boolean,
    rows: { agentId: string | null }[]
  ): Promise<Map<string, string>> {
    const ids = [...new Set(rows.map((r) => r.agentId).filter((id): id is string => !!id))];
    if (ids.length === 0) return new Map();
    const agents = await prisma.agent.findMany({
      where: { id: { in: ids }, ...(operator ? {} : { userId }) },
      select: { id: true, name: true },
    });
    return new Map(agents.map((a) => [a.id, a.name]));
  }

  /** The account's own audit entries, plus failed sign-ins on its email. */
  async activity(user: { id: string; email: string }, after?: string) {
    const rows = await prisma.auditLog.findMany({
      where: {
        OR: [
          { userId: user.id },
          {
            userId: null,
            action: AuditAction.USER_LOGIN_FAILED,
            metadata: { path: ['email'], equals: user.email },
          },
        ],
      },
      orderBy: [{ createdAt: 'desc' }, { id: 'desc' }],
      take: PAGE_SIZE + 1,
      ...(after ? { cursor: { id: after }, skip: 1 } : {}),
      // metadata and errorMessage stay out: they are free-form
      select: {
        id: true,
        action: true,
        status: true,
        severity: true,
        resource: true,
        resourceId: true,
        ipAddress: true,
        userAgent: true,
        createdAt: true,
      },
    });
    const agentIds = rows.filter((r) => r.resource === 'agent').map((r) => r.resourceId ?? '');
    const agents = await prisma.agent.findMany({
      where: { id: { in: agentIds }, userId: user.id },
      select: { id: true, name: true },
    });
    const names = new Map(agents.map((a) => [a.id, a.name]));
    return {
      entries: rows.slice(0, PAGE_SIZE).map(({ createdAt, ...r }) => ({
        ...r,
        at: createdAt.toISOString(),
        agentName: r.resourceId ? (names.get(r.resourceId) ?? null) : null,
      })),
      more: rows.length > PAGE_SIZE,
    };
  }
}

export const dashboardService = new DashboardService();
