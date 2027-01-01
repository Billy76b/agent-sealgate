import { ArtifactType } from '../generated/tenantClient';
import { ProviderName } from '../services/llm/types';

export interface GenerationResult {
  type: ArtifactType;
  code: string;
  provider: ProviderName;
  model: string;
  tokensUsed: number;
}

export interface ArtifactPrompt {
  type: ArtifactType;
  systemPrompt: string;
  userPromptTemplate: (userRequest: string) => string;
}

export interface ReviewFinding {
  severity: 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';
  category: string;
  description: string;
  location?: string;
}

export interface ReviewResult {
  status: 'PASSED' | 'WARNING' | 'FAILED';
  riskScore: number;
  findings: ReviewFinding[];
  summary: string;
}

export interface MintResult {
  artifactId: string;
  reviewId: string;
  userId: string;
  /** The exact signed text, provenance block included. */
  code: string;
  /** SHA-256 hex of code's UTF-8 bytes; agents bind it into their seal. */
  contentHash?: string;
  signature: string;
  publicKey: string;
  /** Extra signatures over the same message (ML-DSA-65), when configured. */
  signatures?: { alg: 'ML-DSA-65'; publicKey: string; signature: string }[];
  /** 2 = artifactId is covered by the signature. 3 = a Markdown or text file. */
  signatureVersion?: 2 | 3;
  format?: string;
  /** Repo-relative path, signed into version 3 seals */
  path?: string;
  review?: { id: string; status: string; accepted: string[] };
  timestamp: string;
  platform: string;
  type: string;
}

// Extended MintResult for Studio operations — includes security report + verification URL.
export interface StudioMintResult extends MintResult {
  securityReport: {
    l1Verdict: string;
    l5Verdict: string;
    l2Verdict?: string;
    l3Verdict?: string;
    l4Verdict?: string;
    finalVerdict: string;
    findings: ReviewFinding[];
    pipelineMs: number;
  };
  verificationUrl: string;
  studioReviewed: true;
  selfCritiqueApplied: boolean;
}

// Persisted record of the full pipeline scan — one row per ReviewRecord.
export interface SecurityScanRecord {
  reviewId: string;
  l1Verdict: string;
  l5Verdict: string;
  l2Verdict?: string;
  l3Verdict?: string;
  l4Verdict?: string;
  finalVerdict: string;
  l1Confidence: number;
  l5Confidence: number;
  l2Confidence?: number;
  l3Confidence?: number;
  l4Confidence?: number;
  pipelineMs: number;
}
