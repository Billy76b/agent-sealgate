import { ArtifactType, Platform, ReviewStatus } from '../generated/tenantClient';
import { TenantPrismaClient } from '../types';
import { ReviewFinding, ReviewResult } from '../types/artifact.types';
import { securityPipeline } from '../agents/pipeline';
import { AgentVerdict } from '../agents/types';
import { sealText } from '../utils/sealFormat';
import { AppError } from '../middleware/errorHandler';
import { ErrorCode } from '../types';

// Inline summary of the pipeline result — returned alongside ReviewResult so
// callers (e.g. StudioService) don't need a second DB round-trip to read it back.
export interface ScanSummary {
  l1Verdict: string;
  l5Verdict: string;
  lakeraVerdict?: string;
  azureVerdict?: string;
  openaiVerdict?: string;
  vtVerdict?: string;
  l2Verdict?: string;
  l3Verdict?: string;
  l4Verdict?: string;
  finalVerdict: string;
  pipelineMs: number;
}

function verdictToStatus(verdict: AgentVerdict): ReviewStatus {
  if (verdict === 'BLOCK') return ReviewStatus.FAILED;
  if (verdict === 'WARN') return ReviewStatus.WARNING;
  return ReviewStatus.PASSED;
}

function scoreFindings(findings: ReviewFinding[]): number {
  let score = 0;
  for (const f of findings) {
    if (f.severity === 'HIGH') score += 40;
    else if (f.severity === 'MEDIUM') score += 15;
    else if (f.severity === 'LOW') score += 5;
  }
  return Math.min(score, 100);
}

function buildSummary(status: ReviewStatus, riskScore: number, findings: ReviewFinding[]): string {
  const highCount = findings.filter((f) => f.severity === 'HIGH').length;
  const medCount = findings.filter((f) => f.severity === 'MEDIUM').length;
  const lowCount = findings.filter((f) => f.severity === 'LOW').length;

  if (status === ReviewStatus.PASSED && findings.length === 0) {
    return 'Artifact passed all security checks. No issues found.';
  }

  const parts: string[] = [`Risk score: ${riskScore}/100.`];
  if (highCount) parts.push(`${highCount} high-severity finding${highCount > 1 ? 's' : ''}.`);
  if (medCount) parts.push(`${medCount} medium-severity finding${medCount > 1 ? 's' : ''}.`);
  if (lowCount) parts.push(`${lowCount} low-severity finding${lowCount > 1 ? 's' : ''}.`);

  if (status === ReviewStatus.FAILED) {
    parts.push('Artifact FAILED review. Minting is blocked.');
  } else if (status === ReviewStatus.WARNING) {
    parts.push('Artifact has warnings. Minting is allowed but review findings before deploying.');
  } else {
    parts.push('Artifact passed review.');
  }

  return parts.join(' ');
}

export class ReviewService {
  async review(
    db: TenantPrismaClient,
    data: {
      userId: string;
      type: ArtifactType;
      platform: Platform;
      code: string;
      format?: 'JSON' | 'MARKDOWN' | 'TEXT';
      studioEnabled?: boolean; // when true, forces Phase B+C regardless of env flag
    }
  ): Promise<{ recordId: string; result: ReviewResult; scanSummary: ScanSummary }> {
    // Parse JSON once — passed into the pipeline so agents don't re-parse
    const format = data.format ?? 'JSON';
    let code = data.code;
    let parsed: Record<string, unknown> | null = null;
    if (format === 'JSON') {
      try {
        parsed = JSON.parse(code);
      } catch {
        // L1 will BLOCK on null parsed — pipeline handles this correctly
      }
    } else {
      // What is reviewed is exactly what gets signed
      try {
        code = sealText(code);
      } catch (err) {
        throw new AppError(400, (err as Error).message, ErrorCode.VALIDATION_ERROR);
      }
    }

    // Run the security pipeline.
    // Phase A (L1 + L5) always runs. Phase B+C (L2/L3/L4) run when LLM review is on.
    // Caller can force Studio mode (StudioService) or fall back to env flag.
    const studioEnabled = data.studioEnabled ?? process.env.ENABLE_SEMANTIC_SCAN === 'true';
    const pipelineResult = await securityPipeline.run(
      {
        code,
        format,
        type: data.type as string,
        platform: data.platform as string,
        userId: data.userId,
        parsed,
        db,
      },
      { studioEnabled }
    );

    // Aggregate all findings from completed phases into a flat list
    const findings: ReviewFinding[] = [
      ...pipelineResult.l1.findings,
      ...pipelineResult.l5.findings,
      ...(pipelineResult.lakeraCheck?.findings ?? []),
      ...(pipelineResult.azureCheck?.findings ?? []),
      ...(pipelineResult.openaiCheck?.findings ?? []),
      ...(pipelineResult.vtCheck?.findings ?? []),
      ...(pipelineResult.l2?.findings ?? []),
      ...(pipelineResult.l3?.findings ?? []),
    ];

    const riskScore = scoreFindings(findings);
    // A warning from any layer stays a warning: the LLM vote can't clear it
    let status = verdictToStatus(pipelineResult.verdict);
    if (status === ReviewStatus.PASSED && findings.some((f) => f.severity === 'MEDIUM')) {
      status = ReviewStatus.WARNING;
    }
    const summary = buildSummary(status, riskScore, findings);

    // Persist the review record and the pipeline scan result in one transaction
    const record = await db.$transaction(async (tx) => {
      const reviewRecord = await tx.reviewRecord.create({
        data: {
          userId: data.userId,
          platform: data.platform,
          artifactType: data.type,
          code,
          format,
          status,
          riskScore,
          findings: findings as object[],
        },
      });

      await tx.securityScanResult.create({
        data: {
          reviewId: reviewRecord.id,
          l1Verdict: pipelineResult.l1.verdict,
          l5Verdict: pipelineResult.l5.verdict,
          lakeraVerdict: pipelineResult.lakeraCheck?.verdict,
          lakeraConfidence: pipelineResult.lakeraCheck?.confidence,
          azureVerdict: pipelineResult.azureCheck?.verdict,
          azureConfidence: pipelineResult.azureCheck?.confidence,
          openaiVerdict: pipelineResult.openaiCheck?.verdict,
          openaiConfidence: pipelineResult.openaiCheck?.confidence,
          vtVerdict: pipelineResult.vtCheck?.verdict,
          l2Verdict: pipelineResult.l2?.verdict,
          l3Verdict: pipelineResult.l3?.verdict,
          l4Verdict: pipelineResult.l4?.verdict,
          finalVerdict: pipelineResult.verdict,
          l1Confidence: pipelineResult.l1.confidence,
          l5Confidence: pipelineResult.l5.confidence,
          vtConfidence: pipelineResult.vtCheck?.confidence,
          l2Confidence: pipelineResult.l2?.confidence,
          l3Confidence: pipelineResult.l3?.confidence,
          l4Confidence: pipelineResult.l4?.confidence,
          pipelineMs: pipelineResult.pipelineMs,
        },
      });

      return reviewRecord;
    });

    const scanSummary: ScanSummary = {
      l1Verdict: pipelineResult.l1.verdict,
      l5Verdict: pipelineResult.l5.verdict,
      lakeraVerdict: pipelineResult.lakeraCheck?.verdict,
      azureVerdict: pipelineResult.azureCheck?.verdict,
      openaiVerdict: pipelineResult.openaiCheck?.verdict,
      vtVerdict: pipelineResult.vtCheck?.verdict,
      l2Verdict: pipelineResult.l2?.verdict,
      l3Verdict: pipelineResult.l3?.verdict,
      l4Verdict: pipelineResult.l4?.verdict,
      finalVerdict: pipelineResult.verdict,
      pipelineMs: pipelineResult.pipelineMs,
    };

    return {
      recordId: record.id,
      result: { status: status as ReviewResult['status'], riskScore, findings, summary },
      scanSummary,
    };
  }
}

export const reviewService = new ReviewService();
