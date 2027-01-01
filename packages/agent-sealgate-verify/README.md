# agent-sealgate-verify

Checks Agent Sealgate seals and agent request signatures. Node.js 18 or later, no dependencies.

It is **not published to npm**. Install it from your clone of the repo:

```bash
npm install /path/to/agent-sealgate/packages/agent-sealgate-verify
```

## Verify a seal

```js
const { verify } = require('agent-sealgate-verify');

const result = await verify(require('./CLAUDE.md.sealgate.json'), {
  trustedKeys: ['<issuer public key, base64>'], // required
  trustedUsers: ['<userId>'], // set this on a server with open sign-up
  apiUrl: 'https://your-sealgate.example', // to check revocation
  requireRevocation: true,
});
// { valid: true, revoked: false }
```

`verify()` checks the manifest, **not the file beside it**. To check that your files still match their seals, use the [scan CLI or GitHub Action](../../README.md#sealing-agent-files).

A manifest's own `publicKey` is never trusted by itself. Public keys to refuse go in `revokedKeys` or `SEALGATE_REVOKED_KEYS`; a key ID has no effect there.

### Post-quantum signatures (optional)

Some seals also carry an ML-DSA-65 signature in `signatures`. To require it, install `@noble/post-quantum@0.7.1` and pin the issuer's key with `trustedPqKeys` (or `SEALGATE_TRUSTED_PQ_KEYS`). The Ed25519 check still has to pass. Without a pinned key, the extra signature is ignored.

## Ask before an action

A sealed file can list `sealgate-actions` as `allow`, `approve` or `deny`. Call this in the tool that performs the action:

```js
const { authorizeAction } = require('agent-sealgate-verify');

const { allowed, reason } = await authorizeAction(manifest, 'send_payment', {
  trustedKeys,
  apiUrl,
  requireRevocation: true,
  approve: async (action) => askAPerson(action), // only for `approve`
});
```

Anything not listed is refused.

## Gate a site

`agent-sealgate-verify/gate` (Node) and `agent-sealgate-verify/edge` (web standard APIs) check agent signatures in front of your routes. See [Gate your own site](../../README.md#gate-your-own-site).

## Other exports

| Function | What it does |
| --- | --- |
| `verifySignature(manifest, options)` | Offline signature and trusted-key check |
| `checkRevocation(artifactId, { apiUrl })` | Ask your server whether a seal was revoked |
| `sealedActions(manifest)` | The file's action list, or `null` |
| `sealText(bytes)` | The text that gets signed for Markdown and text files |
| `agentFileKind(path)` | Type, platform and format of a known agent file |

For agent identity (signing and checking requests), use `require('agent-sealgate-verify/agent')`. See [Agent identity](../../README.md#agent-identity).
