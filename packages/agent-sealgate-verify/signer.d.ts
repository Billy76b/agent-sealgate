import type { Server } from 'http';

export interface SignerOptions {
  agentId: string;
  privateKey: string;
  apiUrl: string;
  files: Array<{ artifactId: string; path: string; format?: 'JSON' | 'MARKDOWN' | 'TEXT' }>;
  allowedOrigins: string[];
  token: string;
  logFile?: string;
  log?: (entry: Record<string, unknown>) => void;
  maxPerMinute?: number;
}

export function createSigner(options: SignerOptions): Server;
export function signViaSigner(
  request: { method: string; url: string; body?: string | Buffer },
  options: { signerUrl: string; token: string }
): Promise<Record<string, string>>;
export function loadConfig(file: string): Omit<SignerOptions, 'token'>;
