import type { GateDecision, GateOptions } from './gate';

export function createEdgeGate(options: GateOptions & { apiUrl: string }): {
  check(request: Request): Promise<GateDecision & { pending: Promise<void> }>;
};
