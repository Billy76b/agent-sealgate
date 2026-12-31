# Signer in its own container

**Not yet run under Docker.** Try it before you rely on it.

1. Put the agent's sealed files in `instructions/`, using the exact files you sealed.
2. Fill in `signer.json`: the agent ID, each file's artifact ID, and the sites it may call.
3. Create `.env` here. Don't commit it.
   ```
   SEALGATE_AGENT_KEY=<the agent's private key>
   SEALGATE_SIGNER_TOKEN=<32 or more random characters>
   ```
4. `docker compose up --build`
5. Read the log: `docker compose exec signer cat /log/signed.jsonl`

The agent asks `$SIGNER_URL/sign`; see [Separate signer](../../README.md#separate-signer). It has no key, can't write the instruction files and can't read the log.

Anyone who controls Docker on this machine can read the key and change all of this.
