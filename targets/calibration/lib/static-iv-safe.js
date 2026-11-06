import crypto from "crypto";

// TRUE NEGATIVE (N-RANDOM-IV-TWIN, GitLab #1090): the benign twin of lib/static-iv.js for
// harvey-static-iv. Same cipher and mode, but the IV is drawn from crypto.randomBytes() on every
// call and prepended to the output so the decryptor can recover it. The rule matches only an IV
// written as a Buffer.from("<literal>") at the call site.
export function encrypt(key, data) {
  const iv = crypto.randomBytes(16);
  const cipher = crypto.createCipheriv("aes-256-cbc", key, iv);
  return Buffer.concat([iv, cipher.update(data), cipher.final()]);
}
