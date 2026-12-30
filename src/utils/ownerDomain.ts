/**
 * Proof that an agent's owner controls a domain: a DNS TXT record naming their
 * account. Only someone who can edit the domain's DNS can publish it, and it
 * is useless to any other account, so it needs no secret.
 */
import { createHash } from 'crypto';
import { Resolver } from 'dns/promises';

export const DOMAIN_LABEL = '_agent-sealgate';
/** How long a check is trusted before DNS is asked again */
export const DOMAIN_RECHECK_MS = 60 * 60 * 1000;
/** How long a domain is still shown while DNS can't be reached */
export const DOMAIN_STALE_MS = 24 * 60 * 60 * 1000;

export type LookupTxt = (name: string) => Promise<string[][]>;

export const lookupTxt: LookupTxt = (name) =>
  new Resolver({ timeout: 2000, tries: 2 }).resolveTxt(name);

/** The record an account must publish to claim a domain. */
export function domainRecord(userId: string, domain: string): { name: string; value: string } {
  const hash = createHash('sha256').update(`agent-sealgate-domain:${userId}`).digest('hex');
  return { name: `${DOMAIN_LABEL}.${domain}`, value: `agent-sealgate-owner=${hash}` };
}

/** A lowercase ASCII domain name (international names in xn-- form), or null. */
export function parseDomain(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const domain = value.trim().toLowerCase().replace(/\.$/, '');
  if (domain.length > 230) return null;
  const labels = domain.split('.');
  if (labels.length < 2) return null;
  if (!labels.every((l) => /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(l))) return null;
  // The last label must be a real top-level name, which rules out IP addresses
  return /^([a-z]{2,}|xn--[a-z0-9-]+)$/.test(labels[labels.length - 1]) ? domain : null;
}

/** published: the record is there; missing: it is not; unknown: DNS didn't answer. */
export async function checkDomain(
  lookup: LookupTxt,
  userId: string,
  domain: string
): Promise<'published' | 'missing' | 'unknown'> {
  const { name, value } = domainRecord(userId, domain);
  try {
    const records = await lookup(name);
    return records.some((chunks) => chunks.join('').trim() === value) ? 'published' : 'missing';
  } catch (err) {
    const code = (err as { code?: string }).code;
    return code === 'ENOTFOUND' || code === 'ENODATA' ? 'missing' : 'unknown';
  }
}
