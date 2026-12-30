/**
 * The text that gets signed for Markdown and text files, and the version 3
 * message. packages/agent-sealgate-verify/files.js must give the same answers.
 */

/** Strict text: no BOM, LF line endings. Nothing else changes. */
export function sealText(input: string): string {
  let text = input;
  if (text.charCodeAt(0) === 0xfeff) text = text.slice(1);
  text = text.replace(/\r\n/g, '\n');
  if (/\p{Surrogate}/u.test(text)) throw new Error('The text is not valid Unicode');
  if (text.includes('\r')) throw new Error('A lone carriage return can hide text; remove it');
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/.test(text))
    throw new Error('Control characters are not allowed');
  return text;
}

export interface SealedReview {
  id: string;
  status: string;
  accepted: string[];
}

export interface SignedFileV3 {
  artifactId: string;
  format: string;
  type: string;
  platform: string;
  path: string;
  code: string;
  userId: string;
  timestamp: string;
  review: SealedReview;
}

/** Key order is part of the format. */
export function canonicalV3(a: SignedFileV3): string {
  return JSON.stringify({
    v: 3,
    artifactId: a.artifactId,
    format: a.format,
    type: a.type,
    platform: a.platform,
    path: a.path,
    code: a.code,
    userId: a.userId,
    timestamp: a.timestamp,
    review: { id: a.review.id, status: a.review.status, accepted: [...a.review.accepted].sort() },
  });
}
