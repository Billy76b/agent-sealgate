import { BotGate } from './botGate.service';

/**
 * Keeps the bot gate's IP lists current.
 *
 * The repo ships a bundled copy of each vendor's published list in
 * config/bots/ranges/. On a real server those copies go stale, so this
 * downloads each vendor's list from its rangesUrl when the server starts and
 * again every day. A failed or empty download keeps the list the gate already
 * has (the bundled copy, or the last good download).
 *
 * Only https URLs are fetched, and each answer is capped in size and time.
 */

export type FetchLike = (
  url: string,
  init: { signal: AbortSignal; headers: Record<string, string> }
) => Promise<{
  ok: boolean;
  status: number;
  text(): Promise<string>;
}>;

export interface RefreshOptions {
  fetchImpl?: FetchLike;
  /** Give up on one download after this long. Default 10 seconds. */
  timeoutMs?: number;
  /** Refuse answers larger than this. Default 5 MB. */
  maxBytes?: number;
}

export interface RefreshResult {
  file: string;
  url: string;
  ok: boolean;
  /** Ranges loaded from the download (ok) */
  count?: number;
  /** Why the download was not used; the old list stays (not ok) */
  error?: string;
}

const DAY_MS = 24 * 60 * 60 * 1000;

/** Download every bot's published list once and load the good ones into the gate. */
export async function refreshRanges(
  gate: BotGate,
  options: RefreshOptions = {}
): Promise<RefreshResult[]> {
  const fetchImpl: FetchLike = options.fetchImpl ?? (fetch as unknown as FetchLike);
  const timeoutMs = options.timeoutMs ?? 10_000;
  const maxBytes = options.maxBytes ?? 5 * 1024 * 1024;

  const seen = new Set<string>();
  const results: RefreshResult[] = [];
  for (const bot of gate.bots) {
    if (!bot.rangesFile || !bot.rangesUrl || seen.has(bot.rangesFile)) continue;
    seen.add(bot.rangesFile);
    const file = bot.rangesFile;
    const url = bot.rangesUrl;
    try {
      if (new URL(url).protocol !== 'https:') throw new Error('only https URLs are fetched');
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), timeoutMs);
      let body: string;
      try {
        const res = await fetchImpl(url, {
          signal: controller.signal,
          headers: { accept: 'application/json' },
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        body = await res.text();
      } finally {
        clearTimeout(timer);
      }
      if (Buffer.byteLength(body) > maxBytes) throw new Error('answer is too large');
      const count = gate.updateRanges(file, JSON.parse(body));
      if (count === 0) throw new Error('no IP ranges found in the answer');
      results.push({ file, url, ok: true, count });
    } catch (err) {
      const e = err as Error;
      results.push({
        file,
        url,
        ok: false,
        error: e.name === 'AbortError' ? 'timed out' : e.message,
      });
    }
  }
  return results;
}

/** On by default in production; BOT_GATE_AUTO_REFRESH=true/false overrides. */
export function autoRefreshFromEnv(env: NodeJS.ProcessEnv = process.env): boolean {
  const v = (env.BOT_GATE_AUTO_REFRESH ?? '').trim().toLowerCase();
  if (['1', 'true', 'yes', 'on'].includes(v)) return true;
  if (['0', 'false', 'no', 'off'].includes(v)) return false;
  return env.NODE_ENV === 'production';
}

function logResults(results: RefreshResult[]): void {
  const failed = results.filter((r) => !r.ok);
  const loaded = results.length - failed.length;
  console.warn(`[BotGate] refreshed ${loaded} of ${results.length} published IP lists`);
  for (const r of failed) {
    console.warn(`[BotGate] kept the old ${r.file}: ${r.url} ${r.error}`);
  }
}

/**
 * Refresh now, then every intervalMs (default daily). The timer does not keep
 * the process alive. Call the returned function to stop it.
 */
export function startAutoRefresh(
  gate: BotGate,
  options: RefreshOptions & { intervalMs?: number; log?: boolean } = {}
): () => void {
  const run = () =>
    refreshRanges(gate, options)
      .then((r) => {
        if (options.log !== false) logResults(r);
      })
      .catch(() => undefined);
  void run();
  const timer = setInterval(run, options.intervalMs ?? DAY_MS);
  timer.unref();
  return () => clearInterval(timer);
}
