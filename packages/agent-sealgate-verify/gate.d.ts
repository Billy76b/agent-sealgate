import type { AgentRecord, NonceStore } from './agent';

export interface GateOptions {
  /** Your site's public address */
  origin: string;
  apiUrl?: string;
  agents?: AgentRecord[];
  mode?: 'watch' | 'enforce';
  requireAgent?: boolean;
  allowedDomains?: string[];
  cacheSeconds?: number;
  nonceStore?: NonceStore;
  report?: { key: string; url?: string };
  onDecision?: (decision: GateDecision) => void;
}

export interface GateDecision {
  allow: boolean;
  outcome: 'PASSED' | 'REFUSED' | 'WOULD_REFUSE';
  signed: boolean;
  reason: string;
  agent?: AgentRecord;
  method: string;
  path: string;
}

export function createGate(options: GateOptions): {
  check(request: {
    method: string;
    path: string;
    headers: unknown;
    body?: string | Buffer;
    bodyMissing?: boolean;
  }): Promise<GateDecision>;
  express(): (req: any, res: any, next: (err?: unknown) => void) => Promise<void>;
  flush(): Promise<void>;
};
