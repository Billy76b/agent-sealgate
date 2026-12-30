/**
 * agent-sealgate-verify/files
 *
 * What the library, the seal command, the scan CLI and the GitHub Action share
 * about agent files: which paths are agent files, what text gets signed, and how
 * a file on disk is compared with its seal. Node.js only, no dependencies.
 */
'use strict';

const fs = require('fs');
const path = require('path');

const SEAL_SUFFIX = '.sealgate.json';
const SKIP_DIRS = new Set([
  '.git',
  'node_modules',
  'dist',
  'build',
  'coverage',
  'vendor',
  '.next',
  '.vercel',
  '.venv',
  'venv',
]);

// [pattern on the repo-relative path, type, platform, format]
const KINDS = [
  [/(^|\/)CLAUDE(\.local)?\.md$/, 'INSTRUCTIONS', 'CLAUDE_CODE', 'MARKDOWN'],
  [/(^|\/)AGENTS\.md$/, 'INSTRUCTIONS', 'ANY', 'MARKDOWN'],
  [/(^|\/)AGENTS\.override\.md$/, 'INSTRUCTIONS', 'CODEX', 'MARKDOWN'],
  [/(^|\/)GEMINI\.md$/, 'INSTRUCTIONS', 'GEMINI', 'MARKDOWN'],
  [/(^|\/)\.github\/copilot-instructions\.md$/, 'INSTRUCTIONS', 'COPILOT', 'MARKDOWN'],
  [/(^|\/)\.claude\/rules\/.+\.md$/, 'RULE', 'CLAUDE_CODE', 'MARKDOWN'],
  [/(^|\/)\.cursor\/rules\/.+\.mdc$/, 'RULE', 'CURSOR', 'MARKDOWN'],
  [/(^|\/)\.github\/instructions\/.+\.instructions\.md$/, 'RULE', 'COPILOT', 'MARKDOWN'],
  [/(^|\/)\.claude\/commands\/.+\.md$/, 'SLASH_COMMAND', 'CLAUDE_CODE', 'MARKDOWN'],
  [/(^|\/)\.github\/prompts\/[^/]+\.prompt\.md$/, 'SLASH_COMMAND', 'COPILOT', 'MARKDOWN'],
  [/(^|\/)\.claude\/agents\/.+\.md$/, 'SUB_AGENT', 'CLAUDE_CODE', 'MARKDOWN'],
  [/(^|\/)\.github\/agents\/[^/]+\.md$/, 'SUB_AGENT', 'COPILOT', 'MARKDOWN'],
  [/(^|\/)SKILL\.md$/, 'SKILL', 'ANY', 'MARKDOWN'],
  [/(^|\/)\.gemini\/commands\/.+\.toml$/, 'SLASH_COMMAND', 'GEMINI', 'TEXT'],
  [/(^|\/)\.mcp\.json$/, 'MCP_SERVER', 'CLAUDE_CODE', 'JSON'],
  // Config files that can run commands or approve servers when a project opens
  [/(^|\/)\.claude\/settings\.json$/, 'OTHER', 'CLAUDE_CODE', 'JSON'],
  [/(^|\/)\.cursor\/(mcp|hooks)\.json$/, 'OTHER', 'CURSOR', 'JSON'],
  [/(^|\/)\.vscode\/mcp\.json$/, 'OTHER', 'COPILOT', 'JSON'],
  [/(^|\/)\.codex\/config\.toml$/, 'OTHER', 'CODEX', 'TEXT'],
];

/** The type, platform and format for a repo-relative path, or null. */
function agentFileKind(filePath) {
  const p = String(filePath).replace(/\\/g, '/');
  const hit = KINDS.find(([re]) => re.test(p));
  return hit ? { type: hit[1], platform: hit[2], format: hit[3] } : null;
}

/** The text that gets signed: strict UTF-8, no BOM, LF line endings. Nothing else changes. */
function sealText(bytes) {
  let text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(
    typeof bytes === 'string' ? Buffer.from(bytes, 'utf8') : bytes
  );
  if (text.charCodeAt(0) === 0xfeff) text = text.slice(1);
  text = text.replace(/\r\n/g, '\n');
  if (text.includes('\r')) throw new Error('A lone carriage return can hide text; remove it');
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/.test(text))
    throw new Error('Control characters are not allowed');
  return text;
}

/** Version 3 message, used for MARKDOWN and TEXT. Key order is part of the format. */
function canonicalV3(a) {
  const review = a.review || {};
  return JSON.stringify({
    v: 3,
    artifactId: a.artifactId || a.id,
    format: a.format,
    type: a.type,
    platform: a.platform,
    path: a.path,
    code: a.code,
    userId: a.userId,
    timestamp: a.timestamp,
    review: {
      id: review.id,
      status: review.status,
      accepted: [...(review.accepted || [])].sort(),
    },
  });
}

/** The nearest folder at or above `from` that holds .git, else `from` itself. */
function repoRoot(from) {
  let dir = path.resolve(from);
  for (;;) {
    if (fs.existsSync(path.join(dir, '.git'))) return dir;
    const up = path.dirname(dir);
    if (up === dir) return path.resolve(from);
    dir = up;
  }
}

/** Walk a repo: files (repo-relative, forward slashes) and links that lead outside it. */
function walk(root) {
  const files = [];
  const outside = [];
  const real = fs.realpathSync(root);
  const visit = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      const rel = path.relative(root, full).replace(/\\/g, '/');
      if (entry.isSymbolicLink()) {
        let target = null;
        try {
          target = fs.realpathSync(full);
        } catch {
          // a broken link has nothing to read
        }
        if (target && target !== real && !target.startsWith(real + path.sep)) outside.push(rel);
        else if (target && fs.statSync(target).isFile()) files.push(rel);
      } else if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name)) visit(full);
      } else {
        files.push(rel);
      }
    }
  };
  visit(path.resolve(root));
  return { files, outside };
}

/**
 * Compare the file beside a manifest with what was signed.
 * @returns {{ok: boolean, error?: string, warning?: string}}
 */
function checkSealedFile(manifestPath, artifact, { root, strictPath } = {}) {
  const target = manifestPath.slice(0, -SEAL_SUFFIX.length);
  const name = path.basename(target);
  const exists = Boolean(name) && fs.existsSync(target) && fs.statSync(target).isFile();

  if (artifact.signatureVersion !== 3) {
    if (!exists) return { ok: true, warning: 'No file beside this seal, so no content was checked' };
    return fs.readFileSync(target, 'utf-8') === artifact.code
      ? { ok: true }
      : { ok: false, error: `${name} does not match the signed content (file was changed)` };
  }

  if (!exists) return { ok: false, error: 'The sealed file is missing' };
  const signedPath = String(artifact.path || '');
  if (path.posix.basename(signedPath) !== name) {
    return { ok: false, error: `This seal is for ${signedPath}, not ${name}` };
  }
  const raw = fs.readFileSync(target);
  let text;
  try {
    text = sealText(raw);
  } catch (err) {
    return { ok: false, error: `${name}: ${err.message}` };
  }
  if (text !== artifact.code) {
    return { ok: false, error: `${name} does not match the signed content (file was changed)` };
  }
  const notes = [];
  const here = path.relative(root || repoRoot(path.dirname(target)), target).replace(/\\/g, '/');
  if (here !== signedPath) {
    if (strictPath) return { ok: false, error: `Sealed as ${signedPath} but found at ${here}` };
    notes.push(`Sealed as ${signedPath} but found at ${here}`);
  }
  if (raw.toString('utf-8') !== artifact.code) notes.push('Only the line endings differ');
  if (artifact.review && artifact.review.status === 'WARNING') {
    notes.push(`Sealed with warnings: ${(artifact.review.accepted || []).join(', ')}`);
  }
  return { ok: true, ...(notes.length && { warning: notes.join('; ') }) };
}

/**
 * Files that should have a seal and don't, plus the seals of those that do, so
 * they get checked even when they sit outside the folder being scanned.
 */
function requiredSeals(root, { agentFiles, paths = [] } = {}) {
  const wanted = new Set(paths.map((p) => String(p).trim().replace(/\\/g, '/')).filter(Boolean));
  const problems = [];
  if (agentFiles) {
    const { files, outside } = walk(root);
    for (const f of files) if (agentFileKind(f)) wanted.add(f);
    for (const f of outside) problems.push({ path: f, error: 'Link leads outside the repo' });
  }
  const manifests = [];
  for (const rel of wanted) {
    const manifest = path.join(root, rel) + SEAL_SUFFIX;
    if (fs.existsSync(manifest)) manifests.push(manifest);
    else problems.push({ path: rel, error: 'This file should be sealed and has no seal' });
  }
  return { manifests, problems };
}

const ACTION_RULES = new Set(['allow', 'approve', 'deny']);
const ACTION_NAME = /^[A-Za-z][\w.:-]{0,79}$/;

/**
 * The actions a sealed file lists under `sealgate-actions`, as a Map of name to
 * 'allow', 'approve' or 'deny'. The list is part of the signed content, so
 * changing it breaks the seal. null means the file has no list. Throws on
 * anything that could be read two ways.
 *
 * Markdown and text:        JSON:
 *   ---                       { "sealgate-actions": { "send_payment": "approve" } }
 *   sealgate-actions:
 *     send_payment: approve
 *   ---
 */
function sealedActions(artifact) {
  const code = String((artifact && artifact.code) || '');
  let pairs;
  if (artifact.signatureVersion === 3) {
    const front = /^---[ \t]*\n([\s\S]*?)\n---[ \t]*(?:\n|$)/.exec(code);
    if (!front) return null;
    const lines = front[1].split('\n');
    const starts = lines.flatMap((l, i) => (/^["']?sealgate-actions["']?[ \t]*:/.test(l) ? [i] : []));
    if (starts.length === 0) return null;
    if (starts.length > 1 || !/^sealgate-actions:[ \t]*$/.test(lines[starts[0]])) {
      throw new Error('sealgate-actions must appear once, followed by indented lines');
    }
    pairs = [];
    for (const line of lines.slice(starts[0] + 1)) {
      if (!line.trim() || line.trimStart().startsWith('#')) continue;
      if (!/^[ \t]/.test(line)) break;
      const m = /^[ \t]+([^\s:][^\s]*?):[ \t]+([a-z]+)[ \t]*(?:#.*)?$/.exec(line);
      if (!m) throw new Error(`Can't read this action line: ${line.trim()}`);
      pairs.push([m[1], m[2]]);
    }
  } else {
    let parsed;
    try {
      parsed = JSON.parse(code);
    } catch {
      return null;
    }
    const list = parsed && parsed['sealgate-actions'];
    if (list === undefined) return null;
    if (!list || typeof list !== 'object' || Array.isArray(list)) {
      throw new Error('sealgate-actions must be an object');
    }
    pairs = Object.entries(list);
  }
  const actions = new Map();
  for (const [name, rule] of pairs) {
    if (!ACTION_NAME.test(name) || !ACTION_RULES.has(rule) || actions.has(name)) {
      throw new Error(`Bad or repeated action: ${name}`);
    }
    actions.set(name, rule);
  }
  return actions;
}

module.exports = {
  sealedActions,
  SEAL_SUFFIX,
  agentFileKind,
  sealText,
  canonicalV3,
  repoRoot,
  checkSealedFile,
  requiredSeals,
};
