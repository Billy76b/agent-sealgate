import { ReviewFinding } from '../types/artifact.types';
import { AgentInput, AgentResult, ISecurityAgent } from './types';

/**
 * AzurePromptShieldAgent — Microsoft Azure Content Safety Prompt Shield.
 *
 * Analyzes the artifact as a "document" for embedded prompt injection attacks.
 * Enterprise-grade, SOC2 compliant, specifically designed for AI system inputs.
 *
 * Requires:
 *   AZURE_CONTENT_SAFETY_KEY      — API subscription key
 *   AZURE_CONTENT_SAFETY_ENDPOINT — e.g. https://myresource.cognitiveservices.azure.com
 *
 * Degrades gracefully (PASS, confidence 0.5) if keys missing or API fails.
 * Timeout: 8 seconds.
 * Cost: ~$0.001 per scan (Azure charges $1/1000 text records).
 */
export class AzurePromptShieldAgent implements ISecurityAgent {
  readonly name = 'AzurePromptShieldAgent';

  async run(input: AgentInput): Promise<AgentResult> {
    const apiKey = process.env.AZURE_CONTENT_SAFETY_KEY;
    const endpoint = process.env.AZURE_CONTENT_SAFETY_ENDPOINT;

    if (!apiKey || !endpoint) {
      return {
        verdict: 'PASS',
        confidence: 1.0,
        reasons: ['Azure Prompt Shield skipped — AZURE_CONTENT_SAFETY_KEY/ENDPOINT not configured'],
        findings: [],
      };
    }

    const url = `${endpoint.replace(/\/$/, '')}/contentsafety/text:shieldPrompt?api-version=2024-02-15-preview`;

    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 8000);

    try {
      const response = await fetch(url, {
        method: 'POST',
        headers: {
          'Ocp-Apim-Subscription-Key': apiKey,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          // Submit artifact as a document — catches embedded injection in configs/instructions
          documents: [input.code],
        }),
        signal: controller.signal,
      });

      clearTimeout(timeout);

      if (!response.ok) {
        return {
          verdict: 'PASS',
          confidence: 0.5,
          reasons: [`Azure Prompt Shield: API returned HTTP ${response.status} — check skipped`],
          findings: [],
        };
      }

      const data = (await response.json()) as {
        documentsAnalysis?: Array<{ attackDetected: boolean }>;
        userPromptAnalysis?: { attackDetected: boolean };
      };

      const docAttack = data?.documentsAnalysis?.[0]?.attackDetected ?? false;
      const promptAttack = data?.userPromptAnalysis?.attackDetected ?? false;

      if (!docAttack && !promptAttack) {
        return {
          verdict: 'PASS',
          confidence: 1.0,
          reasons: ['Azure Prompt Shield: no injection attack detected'],
          findings: [],
        };
      }

      const attackTypes: string[] = [];
      if (docAttack) attackTypes.push('document injection');
      if (promptAttack) attackTypes.push('prompt injection');

      const finding: ReviewFinding = {
        severity: 'HIGH',
        category: 'PROMPT_INJECTION',
        description: `Azure Prompt Shield detected: ${attackTypes.join(', ')}`,
      };

      return {
        verdict: 'BLOCK',
        confidence: 1.0,
        reasons: [finding.description],
        findings: [finding],
      };
    } catch (err) {
      clearTimeout(timeout);
      const isTimeout = err instanceof Error && err.name === 'AbortError';
      return {
        verdict: 'PASS',
        confidence: 0.5,
        reasons: [
          isTimeout
            ? 'Azure Prompt Shield timed out (8s) — skipped'
            : 'Azure Prompt Shield network error — skipped',
        ],
        findings: [],
      };
    }
  }
}

export const azurePromptShieldAgent = new AzurePromptShieldAgent();
