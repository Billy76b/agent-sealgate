# Changing the signing key

Every seal records the public key that signed it (`publicKey`, `keyId`). Three settings decide which keys count:

| Setting | Where | Holds |
| --- | --- | --- |
| `SIGNING_KEY_SEED` or `SIGNING_KEY_SEED_FILE` | Server only | The private seed. Secret. |
| `SEALGATE_TRUSTED_KEYS` | Server and verifiers | Public keys to accept |
| `SEALGATE_REVOKED_KEYS` | Server and verifiers | Public keys to refuse, even if trusted |

`GET /api/keys` lists the server's current and previous keys, and the IDs of revoked ones. Verifiers do **not** read it to update themselves; their settings are changed by hand.

## Planned rotation (the old key is safe)

Old seals keep passing.

1. Make a new seed on your own machine. Don't paste it into a chat, a ticket or a log:

   ```bash
   node -e "const n=require('tweetnacl'),u=require('tweetnacl-util');console.log(u.encodeBase64(n.randomBytes(32)))"
   ```

2. Note the current public key from `GET /api/keys`.
3. In the server's secret settings, replace `SIGNING_KEY_SEED` with the new seed, and add the **old public key** to `SEALGATE_TRUSTED_KEYS`. Redeploy.
4. Check `GET /api/keys`: the new key is `current`, the old one `previous`.
5. Add the new public key to every verifier: `trustedKeys`, `--trusted-key`, or the Action's `trusted-keys`. Keep the old one there too.
6. Store the new seed in your password manager and delete any other copy.

## Leaked key

Old seals must stop passing, including genuine ones: a forged seal can't be told apart from a real one by its signature.

1. Make a new seed, as above.
2. On the server, set the new `SIGNING_KEY_SEED`, put the old public key in `SEALGATE_REVOKED_KEYS`, and remove it from `SEALGATE_TRUSTED_KEYS`. Redeploy.
3. In **every verifier**, add the new key and add the old one to `revokedKeys`, `--revoked-key`, the Action's `revoked-keys` or `SEALGATE_REVOKED_KEYS`. A verifier you miss still accepts forged seals.
4. Review and mint your files again, and replace the old `.sealgate.json` files.
5. Reseal agents that used the old files (`POST /api/agents/:id/reseal`). The agent check looks at which files are listed and whether they are revoked, not which key signed them, so it keeps passing until you do.
6. Work out how the key got out, and close that before relying on the new one. Change the other secrets kept in the same place.

## Post-quantum key (optional)

With `PQ_SIGNING_KEY_SEED` or `PQ_SIGNING_KEY_SEED_FILE` set, new seals also carry an ML-DSA-65 signature. `GET /api/keys` lists its public key under `pqKeys`. Verifiers that pin it (`trustedPqKeys`, `--trusted-pq-key` or `SEALGATE_TRUSTED_PQ_KEYS`) require both signatures, so seals made before you turned it on fail for them; pin it only where every seal is new or re-sealed.

To rotate, set the new seed and add the old public key to `SEALGATE_TRUSTED_PQ_KEYS`. There is no revocation list for these keys yet: to drop a leaked one, remove it from the server setting and from every verifier. The server refuses a stored seal signed by a key it no longer lists.

## What users see

- After a planned rotation: nothing.
- After a leak: "Untrusted issuer key" from the library, CLI and Action for every old seal, and `signatureValid: false` from the server, until the file is sealed again.

## Practice it

`tests/unit/key-rotation.test.ts` seals with one key, rotates, and checks both cases.
