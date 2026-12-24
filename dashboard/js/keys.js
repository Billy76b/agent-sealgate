/**
 * Make a new agent key in this browser. The private half never leaves the page:
 * the server gets the public key and a signature that proves the new key is held.
 */
const PREFIX = 'sealgate-agent-rotate-v1';

const toBase64 = (buffer) => btoa(String.fromCharCode(...new Uint8Array(buffer)));

export async function makeAgentKey(agentId, sealHash) {
  let pair;
  try {
    pair = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
  } catch {
    throw new Error(
      'This browser can’t make this kind of key. Update it, or rotate the key with the agent-sealgate-verify library.'
    );
  }
  const publicKey = toBase64(await crypto.subtle.exportKey('raw', pair.publicKey));
  // A PKCS #8 Ed25519 key ends in the 32-byte seed the library uses as privateKey
  const pkcs8 = await crypto.subtle.exportKey('pkcs8', pair.privateKey);
  const privateKey = toBase64(pkcs8.slice(-32));
  const message = [PREFIX, agentId, publicKey, sealHash].join('\n');
  const signature = await crypto.subtle.sign(
    { name: 'Ed25519' },
    pair.privateKey,
    new TextEncoder().encode(message)
  );
  return { publicKey, privateKey, proof: toBase64(signature) };
}
