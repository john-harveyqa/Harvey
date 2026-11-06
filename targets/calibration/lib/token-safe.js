import crypto from "crypto";

// TRUE NEGATIVE (N-CSPRNG-TOKEN-TWIN, GitLab #1090): the benign twin of lib/token.js for
// harvey-insecure-random-token. The function name still signals a security value ("reset",
// "token"), which is what the rule gates on, but the value comes from crypto.randomBytes() —
// the CSPRNG the rule's message asks for. No Math.random() call, so the pattern has nothing to
// match inside the named function.
export function generateResetToken() {
  return crypto.randomBytes(32).toString("hex");
}
