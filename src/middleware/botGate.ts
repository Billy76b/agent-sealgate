import { Response, NextFunction } from 'express';
import {
  BotDecision,
  BotDetector,
  BotGate,
  BotGateMode,
  loadDetectorPlugins,
  modeFromEnv,
} from '../services/botGate.service';
import { autoRefreshFromEnv, startAutoRefresh } from '../services/botRangesRefresh';
import { agentService, AgentService } from '../services/agent.service';
import { AgentRequest, toIncomingRequest } from './agentSignature';

export interface BotGateMiddlewareOptions {
  /** Defaults to BOT_GATE_MODE (strict when unset), read on every request */
  mode?: BotGateMode;
  gate?: BotGate;
  agents?: AgentService;
  /** Let a request through without any check, e.g. endpoints made for scripts */
  skip?: (req: AgentRequest) => boolean | Promise<boolean>;
  /** Extra detectors that may veto a request. Default: BOT_GATE_PLUGINS. */
  detectors?: BotDetector[];
}

let shared: BotGate | null = null;
let sharedDetectors: BotDetector[] | null = null;
let stopRefresh: (() => void) | null = null;

/**
 * The gate built from config/bots (or BOT_GATE_CONFIG_DIR), loaded once.
 * With BOT_GATE_AUTO_REFRESH on (the default in production), it also downloads
 * each vendor's published IP list now and every day.
 */
export function getBotGate(): BotGate {
  if (!shared) {
    shared = new BotGate();
    if (autoRefreshFromEnv()) stopRefresh = startAutoRefresh(shared);
  }
  return shared;
}

/** Reload config/bots on the next request (after `npm run bots:update`). */
export function resetBotGate(): void {
  if (stopRefresh) stopRefresh();
  stopRefresh = null;
  shared = null;
  sharedDetectors = null;
}

function pluginDetectors(): BotDetector[] {
  if (!sharedDetectors) sharedDetectors = loadDetectorPlugins();
  return sharedDetectors;
}

/**
 * Express middleware that blocks every bot that cannot prove who it is.
 * Signed Agent Sealgate agents pass with req.agent set; known bots pass only from
 * their own IPs; anything else that looks automated is refused with 403.
 */
export function botGate(options: BotGateMiddlewareOptions = {}) {
  const agents = options.agents ?? agentService;
  return async (req: AgentRequest, res: Response, next: NextFunction): Promise<void> => {
    try {
      const mode = options.mode ?? modeFromEnv();
      if (mode === 'off') return next();
      if (options.skip && (await options.skip(req))) return next();

      let block: string | null = null;
      let decision:
        | BotDecision
        | { allow: true; reason: 'agent-signature'; message: string }
        | null = null;
      if (req.headers['signature-input']) {
        const result = await agents.verifyRequest(toIncomingRequest(req));
        if (result.valid) {
          req.agent = result.agent;
          decision = { allow: true, reason: 'agent-signature', message: 'Valid agent signature' };
        } else if (result.error !== 'Unknown agent key') {
          // A key this server does not know may still be a known bot: that case
          // falls through to the name and IP check below.
          block = `Agent signature rejected: ${result.error}`;
        }
      }

      if (!block && !decision) {
        const gate = options.gate ?? getBotGate();
        const d = await gate.decide(String(req.headers['user-agent'] ?? ''), req.ip);
        if (d.allow) decision = d;
        else block = d.message;
      }

      if (!block && decision) {
        for (const detector of options.detectors ?? pluginDetectors()) {
          const v = await detector.inspect({
            method: req.method,
            path: req.path,
            ip: req.ip ?? '',
            userAgent: String(req.headers['user-agent'] ?? ''),
            headers: req.headers,
            agent: req.agent && { id: req.agent.id, name: req.agent.name, owner: req.agent.owner },
            decision,
          });
          if (v && v.verdict === 'block') {
            block = `${detector.name}: ${v.reason ?? 'blocked'}`;
            break;
          }
        }
      }
      if (!block) return next();

      if (mode === 'monitor') {
        console.warn(
          `[BotGate] would block ${req.method} ${req.originalUrl} from ${req.ip}: ${block}`
        );
        return next();
      }
      console.warn(`[BotGate] blocked ${req.method} ${req.originalUrl} from ${req.ip}: ${block}`);
      res.status(403).json({ success: false, error: { message: block, code: 'BOT_NOT_VERIFIED' } });
    } catch (err) {
      next(err);
    }
  };
}
