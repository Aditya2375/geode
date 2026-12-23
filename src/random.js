/** Randomness comes from the platform CSPRNG, never from Math.random. */
export function randomBytes(length) {
  const out = new Uint8Array(length);
  const webCrypto = globalThis.crypto;
  if (!webCrypto || typeof webCrypto.getRandomValues !== 'function') {
    throw new Error('no platform CSPRNG available');
  }
  webCrypto.getRandomValues(out);
  return out;
}
