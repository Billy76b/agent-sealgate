import crypto from 'crypto';
import { controlPrisma as prisma } from '../config/controlPlane';

/**
 * Keeps what the bot gate decided, so the dashboard can show it.
 *
 * - Ordinary browser visits are never recorded, and query strings are dropped,
 *   because they can hold tokens.
 * - Repeats within an hour share one row and only add to its count.
 * - A flood can't fill the database: past MAX_ROWS_PER_HOUR different rows, new
 *   ones are folded into one "many others" row, and past MAX_WRITES_PER_MINUTE
 *   counts wait in memory for a later write. Both limits are per process.
 * - Rows are deleted after GATE_LOG_DAYS (30 by default; 0 records nothing).
 *
 * Recording never throws and never holds a request up for longer than
 * WRITE_TIMEOUT_MS. It is awaited because a serverless host may freeze the
 * process as soon as the reply is sent.
 */

export interface GateLogEntry {
  source: 'GATE' | 'VERIFY';
  outcome: 'PASSED' | 'REFUSED' | 'WOULD_REFUSE';
  /** Short code: agent-signature, ip-range, reverse-dns, allowlisted, spoofed, unverified, detector */
  reason: string;
  detail?: string;
  /** The agent the request claimed to be. Proven only when outcome is PASSED. */
  agentId?: string;
  bot?: string;
  method: string;
  path: string;
  ip?: string;
  userAgent?: string;
}

export const MAX_ROWS_PER_HOUR = 250;
export const MAX_WRITES_PER_MINUTE = 120;
const WRITE_TIMEOUT_MS = 1500;
const HOUR_MS = 3_600_000;
const DAY_MS = 24 * HOUR_MS;

/** Shown in place of a path once an hour has too many different ones. */
export const MANY_OTHERS = '(many others)';

export function gateLogDays(): number {
  const n = parseInt(process.env.GATE_LOG_DAYS ?? '30', 10);
  return Number.isFinite(n) && n >= 0 ? Math.min(n, 365) : 30;
}

/** Cut to length and drop control characters, which have no place in a log. */
function clean(value: string | undefined, max: number): string | null {
  if (!value) return null;
  // eslint-disable-next-line no-control-regex -- removing control characters is the point
  return value.replace(/[\u0000-\u001f\u007f]/g, ' ').slice(0, max) || null;
}

/** The host and path of a URL another service asked about, without its query. */
export function describeTarget(url: string): string {
  try {
    const u = new URL(url);
    return `${u.host}${u.pathname}`;
  } catch {
    return '(not a URL)';
  }
}

interface Row {
  id: string;
  hour: Date;
  source: GateLogEntry['source'];
  outcome: GateLogEntry['outcome'];
  reason: string;
  detail: string | null;
  agentId: string | null;
  bot: string | null;
  method: string;
  path: string;
  ipAddress: string | null;
  userAgent: string | null;
}

export class GateLog {
  private hour = 0;
  private rows = new Set<string>();
  private pending = new Map<string, { row: Row; count: number }>();
  private minute = 0;
  private writes = 0;
  private pruned = 0;

  private toRow(e: GateLogEntry, hour: number): Row {
    const row: Omit<Row, 'id'> = {
      hour: new Date(hour),
      source: e.source,
      outcome: e.outcome,
      reason: e.reason.slice(0, 40),
      detail: clean(e.detail, 300),
      agentId: clean(e.agentId, 64),
      bot: clean(e.bot, 80),
      method: clean(e.method, 10) ?? '',
      path: clean(e.path.split('?')[0], 200) ?? '/',
      ipAddress: clean(e.ip, 64),
      userAgent: clean(e.userAgent, 300),
    };
    return { ...row, id: crypto.createHash('sha256').update(JSON.stringify(row)).digest('hex') };
  }

  async record(entry: GateLogEntry, now = Date.now()): Promise<void> {
    const days = gateLogDays();
    if (days === 0) return;
    try {
      const hour = Math.floor(now / HOUR_MS) * HOUR_MS;
      if (hour !== this.hour) {
        this.hour = hour;
        this.rows.clear();
      }
      let row = this.toRow(entry, hour);
      if (!this.rows.has(row.id) && this.rows.size >= MAX_ROWS_PER_HOUR) {
        row = this.toRow(
          {
            source: entry.source,
            outcome: entry.outcome,
            reason: entry.reason,
            method: '',
            path: MANY_OTHERS,
          },
          hour
        );
      } else {
        this.rows.add(row.id);
      }
      const waiting = this.pending.get(row.id);
      if (waiting) waiting.count++;
      else this.pending.set(row.id, { row, count: 1 });

      let timer: NodeJS.Timeout | undefined;
      await Promise.race([
        this.flush(row.id, now).then(() => this.prune(days, now)),
        new Promise<void>((resolve) => {
          timer = setTimeout(resolve, WRITE_TIMEOUT_MS);
        }),
      ]);
      clearTimeout(timer);
    } catch (err) {
      console.error('[GateLog] Could not record a decision:', (err as Error).message);
    }
  }

  /** Write this row, then a few that were waiting, within the write limit. */
  private async flush(id: string, now: number): Promise<void> {
    const minute = Math.floor(now / 60_000);
    if (minute !== this.minute) {
      this.minute = minute;
      this.writes = 0;
    }
    const ids = [id, ...[...this.pending.keys()].filter((k) => k !== id).slice(0, 3)];
    for (const key of ids) {
      if (this.writes >= MAX_WRITES_PER_MINUTE) return;
      const item = this.pending.get(key);
      if (!item) continue;
      this.pending.delete(key);
      this.writes++;
      const at = new Date(now);
      await prisma.gateEvent.upsert({
        where: { id: key },
        create: { ...item.row, count: item.count, firstAt: at, lastAt: at },
        update: { count: { increment: item.count }, lastAt: at },
      });
    }
  }

  private async prune(days: number, now: number): Promise<void> {
    if (now - this.pruned < HOUR_MS) return;
    this.pruned = now;
    await prisma.gateEvent.deleteMany({ where: { hour: { lt: new Date(now - days * DAY_MS) } } });
  }
}

export const gateLog = new GateLog();
