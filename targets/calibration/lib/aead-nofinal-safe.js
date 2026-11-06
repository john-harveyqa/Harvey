import crypto from "crypto";

// TRUE NEGATIVE (N-AEAD-FINAL-TWIN, GitLab #1090): the benign twin of lib/aead-nofinal.js for
// harvey-aead-decipher-no-final. The same GCM decrypt, but the result is assembled from update()
// AND final(), so the authentication tag is verified before plaintext is returned. The rule
// matches a decipher whose update() result is returned directly with no final() call.
export function decrypt(key, iv, tag, enc) {
  const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv, { authTagLength: 16 });
  decipher.setAuthTag(tag);
  const plain = decipher.update(enc, "hex", "utf8");
  return plain + decipher.final("utf8");
}
