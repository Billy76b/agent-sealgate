import { ArtifactType, Platform } from '../generated/tenantClient';
import { TenantPrismaClient } from '../types';
import { generatorService } from './generator.service';
import { reviewService } from './review.service';
import { mintService } from './mint.service';
import { getProvider } from './llm';
import { ProviderName } from './llm/types';
import { AppError } from '../middleware/errorHandler';
import { ErrorCode } from '../types';
import { ReviewFinding, StudioMintResult } from '../types/artifact.types';

const BASE_URL = process.env.APP_URL ?? 'http://localhost:3000';

// Maps each artifact type to its parent platform
function platformForType(type: ArtifactType): Platform {
  switch (type) {
    case ArtifactType.SLASH_COMMAND:
    case ArtifactType.SUB_AGENT:
    case ArtifactType.MCP_SERVER:
    case ArtifactType.SKILL:
      return Platform.CLAUDE_CODE;
    case ArtifactType.GPT_INSTRUCTIONS:
    case ArtifactType.GPT_ACTION:
      return Platform.CHATGPT;
    case ArtifactType.GEMINI_EXTENSION:
    case ArtifactType.GEMINI_PROMPT:
      return Platform.GEMINI;
    default:
      return Platform.ANY; // sealable only, never generated
  }
}

const SELF_CRITIQUE_SYSTEM = `You are a security reviewer for AI agent artifacts.

You will receive a generated artifact. Your job:
1. Identify any security issues, over-broad permissions, or policy violations.
2. If issues exist, return a corrected version of the artifact with issues resolved.
3. If the artifact is clean, return it unchanged.

You must respond with ONLY a JSON object in this exact structure (no markdown):
{
  "issues": [<string>, ...],
  "correctedCode": <corrected JSON string> | null
}

Set "correctedCode" to null if no corrections are needed.
The correctedCode value must itself be a valid JSON string (the artifact content).`;

interface CritiqueResult {
  issues: string[];
  correctedCode: string | null;
}

async function selfCritique(code: string, type: ArtifactType): Promise<CritiqueResult> {
  const provider = getProvider('anthropic');
  const model = provider.getModel();

  try {
    const response = await provider.generate({
      model,
      systemPrompt: SELF_CRITIQUE_SYSTEM,
      userPrompt: `Review this ${type} artifact:\n\n${code}`,
      maxTokens: 4096,
      temperature: 0,
    });

    const raw = response.text
      .replace(/^```(?:json)?\s*/i, '')
      .replace(/\s*```\s*$/i, '')
      .trim();

    const parsed = JSON.parse(raw) as Partial<CritiqueResult>;
    return {
      issues: Array.isArray(parsed.issues) ? parsed.issues : [],
      correctedCode: typeof parsed.correctedCode === 'string' ? parsed.correctedCode : null,
    };
  } catch {
    // Self-critique failure is non-fatal — proceed with original code
    return { issues: [], correctedCode: null };
  }
}

export class StudioService {
  /**
   * Atomic Generate → Self-Critique → 5-Layer Review → Mint pipeline.
   *
   * Runs the full 5-layer security pipeline regardless of ENABLE_SEMANTIC_SCAN env flag.
   *
   * Returns an extended MintResult that includes:
   *   - Full security report (per-layer verdicts + findings)
   *   - Public verification URL
   *   - selfCritiqueApplied flag
   */
  async generateAndMint(
    db: TenantPrismaClient,
    data: {
      userId: string;
      type: ArtifactType;
      prompt: string;
      provider?: ProviderName;
      label?: string;
    }
  ): Promise<StudioMintResult> {
    const platform = platformForType(data.type);

    // ── Step 1: Generate ─────────────────────────────────────────────────────
    const generated = await generatorService.generate(
      data.type,
      data.prompt,
      data.provider ?? 'anthropic'
    );

    // ── Step 2: Self-critique ────────────────────────────────────────────────
    const critique = await selfCritique(generated.code, data.type);
    let finalCode = generated.code;
    let selfCritiqueApplied = false;

    if (critique.correctedCode !== null) {
      // Validate the corrected code is still valid JSON before accepting
      try {
        JSON.parse(critique.correctedCode);
        finalCode = critique.correctedCode;
        selfCritiqueApplied = true;
      } catch {
        // Corrected code is broken JSON — fall back to original
      }
    }

    // ── Step 3: Full 5-layer pipeline review (Studio = always enabled) ───────
    const { recordId, result, scanSummary } = await reviewService.review(db, {
      userId: data.userId,
      type: data.type,
      platform,
      code: finalCode,
      studioEnabled: true,
    });

    if (result.status === 'FAILED') {
      throw new AppError(
        422,
        `Generated artifact failed security review and cannot be minted. ${result.summary}`,
        ErrorCode.VALIDATION_ERROR
      );
    }

    // ── Step 4: Mint ─────────────────────────────────────────────────────────
    const mintResult = await mintService.mint(db, {
      userId: data.userId,
      reviewId: recordId,
      label: data.label,
    });

    // scanSummary comes directly from the pipeline result — no extra DB round-trip needed
    const securityReport = {
      l1Verdict: scanSummary.l1Verdict,
      l5Verdict: scanSummary.l5Verdict,
      l2Verdict: scanSummary.l2Verdict,
      l3Verdict: scanSummary.l3Verdict,
      l4Verdict: scanSummary.l4Verdict,
      finalVerdict: scanSummary.finalVerdict,
      findings: result.findings as ReviewFinding[],
      pipelineMs: scanSummary.pipelineMs,
    };

    return {
      ...mintResult,
      securityReport,
      verificationUrl: `${BASE_URL}/verify/${mintResult.artifactId}`,
      studioReviewed: true,
      selfCritiqueApplied,
    };
  }
}

export const studioService = new StudioService();
