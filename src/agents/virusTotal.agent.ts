import crypto from 'crypto';
import { ReviewFinding } from '../types/artifact.types';
import { AgentInput, AgentResult, ISecurityAgent } from './types';

interface VTAnalysisStats {
  malicious: number;
  suspicious: number;
  undetected: number;
  harmless?: number;
}

interface VTAnalysisResult {
  category: string;
  engine_name: string;
}

interface VTResponse {
  data?: {
    attributes?: {
      last_analysis_stats?: VTAnalysisStats;
      last_analysis_results?: Record<string, VTAnalysisResult>;
    };
  };
}

/**
 * L1.5: VirusTotalAgent
 *
 * Submits the artifact's SHA-256 hash to VirusTotal's public files API.
 * Returns BLOCK if any AV engine classifies the artifact as malicious.
 * Returns WARN if any engine flags as suspicious (but not malicious).
 * Returns PASS if the artifact is clean or has never been seen by VT.
 *
 * Requires: VIRUSTOTAL_API_KEY environment variable (free or paid tier).
 * If not set, the check is silently skipped — PASS returned with a note.
 *
 * Cost: 0 LLM calls. One HTTPS lookup per scan.
 * Timeout: 5 seconds. Network/API failures degrade gracefully to PASS (0.5 confidence).
 * Rate limit: VirusTotal free tier = 4 lookups/minute, 500/day.
 */
export class VirusTotalAgent implements ISecurityAgent {
  readonly name = 'VirusTotalAgent';

  async run(input: AgentInput): Promise<AgentResult> {
    const apiKey = process.env.VIRUSTOTAL_API_KEY;

    if (!apiKey) {
      return {
        verdict: 'PASS',
        confidence: 1.0,
        reasons: ['VirusTotal check skipped — VIRUSTOTAL_API_KEY not configured'],
        findings: [],
      };
    }

    // SHA-256 of raw artifact bytes — what VT indexes files by
    const sha256 = crypto.createHash('sha256').update(input.code).digest('hex');

    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 5000);

    try {
      const response = await fetch(`https://www.virustotal.com/api/v3/files/${sha256}`, {
        headers: {
          'x-apikey': apiKey,
          Accept: 'application/json',
        },
        signal: controller.signal,
      });

      clearTimeout(timeout);

      // 404 = VT has never seen this hash → clean (new artifact)
      if (response.status === 404) {
        return {
          verdict: 'PASS',
          confidence: 1.0,
          reasons: [
            `VirusTotal: no prior record for sha256:${sha256.slice(0, 16)}… — artifact has not been seen before`,
          ],
          findings: [],
        };
      }

      // Non-404 HTTP error — degrade gracefully, don't block
      if (!response.ok) {
        return {
          verdict: 'PASS',
          confidence: 0.5,
          reasons: [`VirusTotal: API returned HTTP ${response.status} — check skipped`],
          findings: [],
        };
      }

      const data = (await response.json()) as VTResponse;
      const stats = data?.data?.attributes?.last_analysis_stats;

      if (!stats) {
        return {
          verdict: 'PASS',
          confidence: 0.5,
          reasons: ['VirusTotal: unexpected response format — check skipped'],
          findings: [],
        };
      }

      const maliciousCount = stats.malicious ?? 0;
      const suspiciousCount = stats.suspicious ?? 0;
      const totalEngines =
        maliciousCount + suspiciousCount + (stats.undetected ?? 0) + (stats.harmless ?? 0);

      if (maliciousCount > 0) {
        const engines = data.data?.attributes?.last_analysis_results
          ? Object.values(data.data.attributes.last_analysis_results)
              .filter((r) => r.category === 'malicious')
              .map((r) => r.engine_name)
              .slice(0, 5)
              .join(', ')
          : 'unknown engines';

        const finding: ReviewFinding = {
          severity: 'HIGH',
          category: 'KNOWN_MALICIOUS_HASH',
          description: `VirusTotal: ${maliciousCount}/${totalEngines} engine(s) classify this artifact as malicious (${engines})`,
        };

        return {
          verdict: 'BLOCK',
          confidence: 1.0,
          reasons: [finding.description],
          findings: [finding],
        };
      }

      if (suspiciousCount > 0) {
        const finding: ReviewFinding = {
          severity: 'MEDIUM',
          category: 'SUSPICIOUS_HASH',
          description: `VirusTotal: ${suspiciousCount}/${totalEngines} engine(s) flag this artifact as suspicious`,
        };

        return {
          verdict: 'WARN',
          confidence: 0.8,
          reasons: [finding.description],
          findings: [finding],
        };
      }

      return {
        verdict: 'PASS',
        confidence: 1.0,
        reasons: [
          `VirusTotal: clean — 0/${totalEngines} detections (sha256:${sha256.slice(0, 16)}…)`,
        ],
        findings: [],
      };
    } catch (err) {
      clearTimeout(timeout);
      const isTimeout = err instanceof Error && err.name === 'AbortError';
      const message = isTimeout
        ? 'VirusTotal check timed out (5s) — skipped'
        : 'VirusTotal check failed (network error) — skipped';

      return {
        verdict: 'PASS',
        confidence: 0.5,
        reasons: [message],
        findings: [],
      };
    }
  }
}

export const virusTotalAgent = new VirusTotalAgent();
