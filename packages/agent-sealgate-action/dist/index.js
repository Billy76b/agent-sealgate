"use strict";
/**
 * Agent Sealgate GitHub Action
 *
 * Scans a directory for Agent Sealgate artifact manifest files (.sealgate.json)
 * and verifies each artifact's Ed25519 signature and revocation status.
 *
 * Trust model: a manifest's publicKey is attacker-controlled, so it is only
 * accepted when it matches one of the pinned `trusted-keys`. With no trusted
 * key configured the action fails instead of passing.
 *
 * File binding: for X.sealgate.json, the sibling file X must be exactly the
 * signed code, so editing CLAUDE.md without re-signing fails the check.
 */
var __createBinding = (this && this.__createBinding) || (Object.create ? (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    var desc = Object.getOwnPropertyDescriptor(m, k);
    if (!desc || ("get" in desc ? !m.__esModule : desc.writable || desc.configurable)) {
      desc = { enumerable: true, get: function() { return m[k]; } };
    }
    Object.defineProperty(o, k2, desc);
}) : (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    o[k2] = m[k];
}));
var __setModuleDefault = (this && this.__setModuleDefault) || (Object.create ? (function(o, v) {
    Object.defineProperty(o, "default", { enumerable: true, value: v });
}) : function(o, v) {
    o["default"] = v;
});
var __importStar = (this && this.__importStar) || (function () {
    var ownKeys = function(o) {
        ownKeys = Object.getOwnPropertyNames || function (o) {
            var ar = [];
            for (var k in o) if (Object.prototype.hasOwnProperty.call(o, k)) ar[ar.length] = k;
            return ar;
        };
        return ownKeys(o);
    };
    return function (mod) {
        if (mod && mod.__esModule) return mod;
        var result = {};
        if (mod != null) for (var k = ownKeys(mod), i = 0; i < k.length; i++) if (k[i] !== "default") __createBinding(result, mod, k[i]);
        __setModuleDefault(result, mod);
        return result;
    };
})();
Object.defineProperty(exports, "__esModule", { value: true });
const fs = __importStar(require("fs"));
const path = __importStar(require("path"));
const crypto_1 = require("crypto");
// Bundled into dist by ncc; also used by the library and the scan CLI
const { canonicalV3, checkSealedFile, repoRoot, requiredSeals } = require('../../agent-sealgate-verify/files');
// GitHub keeps the dashes in input names (INPUT_TRUSTED-KEYS)
function input(name) {
    const upper = name.toUpperCase();
    return process.env[`INPUT_${upper}`] || process.env[`INPUT_${upper.replace(/-/g, '_')}`];
}
const SEALGATE_API = (input('api-url') || '').replace(/\/+$/, '');
const API_KEY = input('api-key') || '';
const SCAN_PATH = input('scan-path') || '.claude';
const FAIL_ON_REVOKED = input('fail-on-revoked') !== 'false';
const FAIL_ON_UNSIGNED = input('fail-on-unsigned') !== 'false';
const FAIL_ON_REVOCATION_ERROR = input('fail-on-revocation-error') !== 'false';
const ALLOW_LEGACY = input('allow-legacy') === 'true';
const TRUSTED_USERS = new Set([input('trusted-users') || '', process.env.SEALGATE_TRUSTED_USERS || '']
    .join(',')
    .split(/[,\n]/)
    .map((u) => u.trim())
    .filter(Boolean));
const ED25519_PUBLIC_KEY_BYTES = 32;
const ROOT = path.resolve(input('root') || repoRoot(process.cwd()));
const STRICT_PATH = input('strict-path') === 'true';
const REQUIRE_AGENT_FILES = input('require-agent-files') === 'true';
const REQUIRED_PATHS = (input('require') || '')
    .split(/[,\n]/)
    .map((p) => p.trim())
    .filter(Boolean);
function normalizeKey(key) {
    if (typeof key !== 'string' || key.trim() === '')
        return null;
    const bytes = Buffer.from(key.trim(), 'base64');
    if (bytes.length !== ED25519_PUBLIC_KEY_BYTES)
        return null;
    return bytes.toString('base64');
}
function loadTrustedKeys() {
    const raw = [input('trusted-keys') || '', process.env.SEALGATE_TRUSTED_KEYS || '']
        .join(',')
        .split(/[,\n]/);
    const keys = new Set();
    for (const k of raw) {
        const n = normalizeKey(k);
        if (n)
            keys.add(n);
    }
    const revoked = [input('revoked-keys') || '', process.env.SEALGATE_REVOKED_KEYS || '']
        .join(',')
        .split(/[,\n]/);
    for (const k of revoked) {
        const n = normalizeKey(k);
        if (n)
            keys.delete(n);
    }
    return keys;
}
function base64ToBytes(b64) {
    return new Uint8Array(Buffer.from(b64, 'base64'));
}
function canonicalMessage(artifact) {
    const { code, type, userId, timestamp } = artifact;
    if (artifact.signatureVersion === 3)
        return canonicalV3(artifact);
    if (artifact.signatureVersion === 2) {
        return JSON.stringify({ v: 2, artifactId: artifact.artifactId, code, type, userId, timestamp });
    }
    return JSON.stringify({ code, type, userId, timestamp });
}
async function verifySignature(artifact, trustedKeys) {
    for (const f of ['code', 'type', 'userId', 'timestamp', 'signature', 'publicKey']) {
        if (!artifact[f])
            return { ok: false, reason: `Manifest is missing ${f}` };
    }
    const bindsId = artifact.signatureVersion === 2 || artifact.signatureVersion === 3;
    if (bindsId && !artifact.artifactId) {
        return { ok: false, reason: 'Manifest is missing artifactId' };
    }
    if (!bindsId && !ALLOW_LEGACY) {
        return { ok: false, reason: 'Legacy v1 signature rejected (artifactId is not signed)' };
    }
    const key = normalizeKey(artifact.publicKey);
    if (!key || !trustedKeys.has(key)) {
        return { ok: false, reason: 'Untrusted issuer key (not one of the pinned trusted-keys)' };
    }
    const message = new TextEncoder().encode(canonicalMessage(artifact));
    const sigBytes = base64ToBytes(artifact.signature);
    const keyBytes = base64ToBytes(artifact.publicKey);
    const cryptoKey = await crypto_1.webcrypto.subtle.importKey('raw', keyBytes, { name: 'Ed25519' }, false, ['verify']);
    const ok = await crypto_1.webcrypto.subtle.verify('Ed25519', cryptoKey, sigBytes, message);
    if (!ok)
        return { ok: false, reason: 'Signature does not match the content' };
    if (TRUSTED_USERS.size && !TRUSTED_USERS.has(artifact.userId)) {
        return { ok: false, reason: 'Untrusted signer (userId is not in trusted-users)' };
    }
    return { ok: true };
}
async function checkRevocation(artifactId) {
    const url = `${SEALGATE_API}/api/studio/revoked/${encodeURIComponent(artifactId)}`;
    const res = await fetch(url, {
        headers: API_KEY ? { 'X-API-Key': API_KEY } : {},
    });
    if (!res.ok) {
        throw new Error(`Revocation check HTTP ${res.status}`);
    }
    const json = (await res.json());
    if (!json || !json.data || typeof json.data.revoked !== 'boolean') {
        throw new Error('Revocation check returned an unexpected response');
    }
    return { revoked: json.data.revoked, revokedAt: json.data.revokedAt };
}
function findManifests(dir) {
    const results = [];
    if (!fs.existsSync(dir))
        return results;
    const walk = (current) => {
        for (const entry of fs.readdirSync(current, { withFileTypes: true })) {
            const full = path.join(current, entry.name);
            if (entry.isDirectory()) {
                walk(full);
            }
            else if (entry.name.endsWith('.sealgate.json')) {
                results.push(full);
            }
        }
    };
    walk(dir);
    return results;
}
async function run() {
    const required = requiredSeals(ROOT, { agentFiles: REQUIRE_AGENT_FILES, paths: REQUIRED_PATHS });
    const manifests = [
        ...new Set([...findManifests(SCAN_PATH), ...required.manifests].map((m) => path.resolve(m))),
    ];
    const mustFind = REQUIRE_AGENT_FILES || REQUIRED_PATHS.length > 0;
    if (manifests.length === 0 && !mustFind) {
        console.log(`No .sealgate.json files found in ${SCAN_PATH}`);
        setOutput('verified-count', '0');
        setOutput('failed-count', '0');
        setOutput('report', JSON.stringify([]));
        return;
    }
    console.log(`Found ${manifests.length} artifact manifest(s) in ${SCAN_PATH}`);
    const trustedKeys = loadTrustedKeys();
    if (trustedKeys.size === 0 && manifests.length > 0) {
        console.error('::error::No trusted issuer key configured. Set the trusted-keys input (base64 Ed25519 public keys). ' +
            "A manifest's own publicKey is never trusted by itself.");
        setOutput('verified-count', '0');
        setOutput('failed-count', String(manifests.length));
        setOutput('report', JSON.stringify([]));
        process.exitCode = 1;
        return;
    }
    const results = required.problems.map((p) => ({
        file: p.path,
        artifactId: 'none',
        signatureValid: false,
        revoked: false,
        error: p.error,
    }));
    if (manifests.length === 0 && results.length === 0) {
        results.push({ file: ROOT, artifactId: 'none', signatureValid: false, revoked: false, error: 'No seals found' });
    }
    for (const manifestPath of manifests) {
        let artifact;
        try {
            artifact = JSON.parse(fs.readFileSync(manifestPath, 'utf-8'));
        }
        catch (err) {
            results.push({
                file: manifestPath,
                artifactId: 'unknown',
                signatureValid: false,
                revoked: false,
                error: `Failed to parse manifest: ${err instanceof Error ? err.message : String(err)}`,
            });
            continue;
        }
        const result = {
            file: manifestPath,
            artifactId: artifact.artifactId,
            signatureValid: false,
            revoked: false,
        };
        try {
            const sig = await verifySignature(artifact, trustedKeys);
            result.signatureValid = sig.ok;
            if (!sig.ok)
                result.error = sig.reason;
        }
        catch (err) {
            result.error = `Signature check failed: ${err instanceof Error ? err.message : String(err)}`;
        }
        if (result.signatureValid) {
            const target = checkSealedFile(manifestPath, artifact, { root: ROOT, strictPath: STRICT_PATH });
            if (!target.ok) {
                result.signatureValid = false;
                result.error = target.error;
            }
            else if (target.warning) {
                result.warning = target.warning;
            }
        }
        if (artifact.signatureVersion !== 2 && artifact.signatureVersion !== 3) {
            result.warning = 'Legacy v1 signature: artifactId is not covered by the signature';
        }
        if (!SEALGATE_API) {
            result.warning = (result.warning ? result.warning + '; ' : '') + 'Revocation not checked: no api-url set';
        }
        else {
            try {
                const rev = await checkRevocation(artifact.artifactId);
                result.revoked = rev.revoked;
                if (rev.revokedAt)
                    result.revokedAt = rev.revokedAt;
            }
            catch (err) {
                result.error =
                    (result.error ? result.error + '; ' : '') +
                        `Revocation check failed: ${err instanceof Error ? err.message : String(err)}`;
                if (FAIL_ON_REVOCATION_ERROR)
                    result.revocationFailed = true;
            }
        }
        results.push(result);
    }
    let failed = 0;
    for (const r of results) {
        const status = r.signatureValid && !r.revoked && !r.revocationFailed ? '✓' : '✗';
        console.log(`${status} ${r.file} (${r.artifactId})`);
        if (!r.signatureValid && !r.error)
            console.log(`  → Signature invalid`);
        if (r.revoked)
            console.log(`  → REVOKED${r.revokedAt ? ` at ${r.revokedAt}` : ''}`);
        if (r.error)
            console.log(`  → Error: ${r.error}`);
        if (r.warning)
            console.log(`::warning::${r.file}: ${r.warning}`);
        if (!r.signatureValid || r.revoked || r.revocationFailed)
            failed++;
    }
    const verified = results.length - failed;
    setOutput('verified-count', String(verified));
    setOutput('failed-count', String(failed));
    setOutput('report', JSON.stringify(results));
    if (failed > 0) {
        const revokedCount = results.filter((r) => r.revoked).length;
        const unsignedCount = results.filter((r) => !r.signatureValid).length;
        if (FAIL_ON_REVOKED && revokedCount > 0) {
            process.exitCode = 1;
            console.error(`::error::${revokedCount} revoked artifact(s) found. Remove or replace them before merging.`);
        }
        if (FAIL_ON_UNSIGNED && unsignedCount > 0) {
            process.exitCode = 1;
            console.error(`::error::${unsignedCount} artifact(s) failed signature, trusted-key or file checks.`);
        }
        const revocationFailedCount = results.filter((r) => r.revocationFailed).length;
        if (revocationFailedCount > 0) {
            process.exitCode = 1;
            console.error(`::error::${revocationFailedCount} artifact(s) could not be checked for revocation.`);
        }
    }
    else {
        console.log(`All ${verified} artifact(s) verified successfully.`);
    }
}
function setOutput(name, value) {
    const outputFile = process.env.GITHUB_OUTPUT;
    if (outputFile) {
        fs.appendFileSync(outputFile, `${name}=${value}\n`);
    }
    else {
        console.log(`::set-output name=${name}::${value}`);
    }
}
run().catch((err) => {
    console.error('Action failed:', err);
    process.exit(1);
});
