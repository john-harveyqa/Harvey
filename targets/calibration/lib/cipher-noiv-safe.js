import crypto from "crypto";

// TRUE NEGATIVE (N-CIPHERIV-TWIN, GitLab #1090): the benign twin of lib/cipher-noiv.js for
// harvey-crypto-createcipher and for the registry pack rule
// javascript.node-crypto.security.create-de-cipher-no-iv, which co-fires on the same positive.
// Same function, but through createCipheriv() with a fresh random IV per call — the explicit-IV
// API both rules exist to steer code toward. Same shape as lib/cipher-iv.js (N-CIPHER-IV-OK),
// whose name the twin derivation cannot pair with cipher-noiv.js.
export function encryptToken(secret, data) {
  const iv = crypto.randomBytes(16);
  const cipher = crypto.createCipheriv("aes-256-ctr", secret, iv);
  return Buffer.concat([iv, cipher.update(data), cipher.final()]);
}
