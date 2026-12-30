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
 * On success req.agent holds the agent's public record. With allowedDomains,
 * the owner must also have proved one of those domains.
 */
export function requireAgentSignature(
  service: AgentService = agentService,
  options: { allowedDomains?: string[] } = {}
) {
  const domains = options.allowedDomains?.map((d) => d.toLowerCase());
  const admit = (req: AgentRequest, res: Response, next: NextFunction): void => {
    const domain = req.agent?.verifiedDomain;
    if (domains && !(domain && domains.includes(domain))) {
      res.status(403).json({
        success: false,
        error: {
          message: 'Agent owner has no verified domain on the allowed list',
          code: 'AGENT_DOMAIN_NOT_ALLOWED',
        },
      });
      return;
    }
    next();
  };
  return async (req: AgentRequest, res: Response, next: NextFunction): Promise<void> => {
    try {
      // Already checked (and its nonce spent) by the bot gate
      if (req.agent) return admit(req, res, next);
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
      admit(req, res, next);
    } catch (err) {
      next(err);
    }
  };
}
