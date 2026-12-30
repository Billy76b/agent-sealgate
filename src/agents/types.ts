import { ArtifactType, Platform } from '../generated/tenantClient';
import { TenantPrismaClient } from '../types';
import { ReviewFinding } from '../types/artifact.types';

// The three possible verdicts every agent returns.
// BLOCK is hard — no agent or consensus can override it.
// WARN promotes to PASS only when consensus threshold is met (Phase 3).
// PASS means the agent found nothing of concern.
export type AgentVerdict = 'PASS' | 'WARN' | 'BLOCK';

// Every agent returns this shape.
export interface AgentResult {
  verdict: AgentVerdict;
  confidence: number; // 0–1. Deterministic agents always return 1.0.
  reasons: string[];
  findings: ReviewFinding[];
}

// Every agent receives this shape.
export interface AgentInput {
  code: string;
  format?: 'JSON' | 'MARKDOWN' | 'TEXT'; // absent means JSON
  type: ArtifactType | string;
  platform: Platform | string;
  userId: string;
  parsed: Record<string, unknown> | null; // null if code is not valid JSON
  db?: TenantPrismaClient; // tenant DB client — required by ProvenanceAgent
}

// The pipeline result returned to ReviewService.
// L2/L3/L4 are undefined when LLM review is off (Phase A only).
// Content scanner fields are undefined when their respective API keys are not configured.
export interface PipelineResult {
  verdict: AgentVerdict;
  l1: AgentResult;
  l5: AgentResult;
  // L1.5: content scanners — run in parallel after Phase A
  lakeraCheck?: AgentResult; // Lakera Guard — prompt injection
  azureCheck?: AgentResult; // Azure Prompt Shield — document injection
  openaiCheck?: AgentResult; // OpenAI Moderation — harmful content
  vtCheck?: AgentResult; // VirusTotal — known malware hash
  l2?: AgentResult;
  l3?: AgentResult;
  l4?: AgentResult;
  pipelineMs: number;
  shortCircuited: boolean; // true when any BLOCK terminated pipeline early
}

// Contract every security agent must implement.
// Mirrors the LLMProvider pattern in services/llm/types.ts.
export interface ISecurityAgent {
  readonly name: string;
  run(input: AgentInput): Promise<AgentResult>;
}
