import crypto from "crypto";

// TRUE NEGATIVE (N-RANDOMBYTES-TWIN, GitLab #1090): the benign twin of lib/pseudorandom.js for
// harvey-crypto-pseudorandombytes. Same reset-token minting, but from crypto.randomBytes(), the
// CSPRNG. The rule matches the pseudoRandomBytes identifier exactly; randomBytes is a different name.
export function generateResetToken() {
  return crypto.randomBytes(16).toString("hex");
}
