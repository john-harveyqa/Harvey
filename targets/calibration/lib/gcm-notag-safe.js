import crypto from "crypto";

// TRUE NEGATIVE (N-GCM-TAGLEN-TWIN, GitLab #1090): the benign twin of lib/gcm-notag.js for
// harvey-gcm-no-authtaglength. The same AES-GCM decrypt, with the 4-argument options form pinning
// authTagLength to 16 and the full tag set before .final() verifies it. The rule matches only the
// 3-argument createDecipheriv on a GCM algorithm.
export function decrypt(key, iv, tag, enc) {
  const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv, { authTagLength: 16 });
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(enc), decipher.final()]);
}
