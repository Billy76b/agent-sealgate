import { Request, Response, NextFunction } from 'express';
import { agentService, AgentService, AgentView } from '../services/agent.service';
import { IncomingAgentRequest } from '../utils/agentSignature';

export interface AgentRequest extends Request {
  /** Set when the request carries a valid agent signature */
  agent?: AgentView;
  /** Raw body bytes, captured by express.json in app.ts */
  rawBody?: Buffer;
}

/**
 * The URL an agent must have signed. It comes from our configured public address,
 * never the client's Host header. With none configured in production this is
 * empty, so signature checks fail closed.
 */
function requestUrl(req: AgentRequest): string {
  const base = process.env.PUBLIC_URL || process.env.APP_URL;
  if (base) return `${new URL(base).origin}${req.originalUrl}`;
  if (process.env.NODE_ENV === 'production') return '';
  return `${req.protocol}://${req.get('host') ?? 'localhost'}${req.originalUrl}`;
}

/** The absolute URL and raw body of an Express request, for signature checks. */
export function toIncomingRequest(req: AgentRequest): IncomingAgentRequest {
  return {
    method: req.method,
    url: requestUrl(req),
    headers: req.headers,
    body: req.rawBody,
  };
}

/**
 * Express middleware: only let the request through if it was signed by a
 * registered, unrevoked agent whose sealed instruction files are unchanged.
 * On success req.agent holds the agent's public record.
 */
export function requireAgentSignature(service: AgentService = agentService) {
  return async (req: AgentRequest, res: Response, next: NextFunction): Promise<void> => {
    try {
      // Already checked (and its nonce spent) by the bot gate
      if (req.agent) return next();
      const result = await service.verifyRequest(toIncomingRequest(req));
      if (!result.valid) {
        res.status(401).json({
          success: false,
          error: {
            message: result.error ?? 'Agent signature required',
            code: 'AGENT_SIGNATURE_INVALID',
          },
        });
        return;
      }
      req.agent = result.agent;
      next();
    } catch (err) {
      next(err);
    }
  };
}
