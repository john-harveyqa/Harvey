import crypto from "crypto";

// TRUE NEGATIVE (N-AES-GCM-TWIN, GitLab #1090): the benign twin of lib/crypto.js for
// harvey-weak-cipher. The same encrypt function, with AES-256-GCM (an authenticated mode) and a
// fresh random IV per call. The rule's metavariable-regex is anchored to the broken families
// (DES/3DES/RC2/RC4/Blowfish/CAST) and any `*-ecb` mode; "aes-256-gcm" matches none of them.
export function encrypt(key, data) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const body = Buffer.concat([cipher.update(data), cipher.final()]);
  return Buffer.concat([iv, cipher.getAuthTag(), body]);
}
