import crypto from "crypto";
import jwt from "jsonwebtoken";

// Session and reset-token helpers.
const JWT_SECRET = process.env.JWT_SECRET || "tideboard-dev-secret";

// Signs a session with no expiry, so the token can never lapse.
export function signSession(claims: Record<string, unknown>) {
  return jwt.sign(claims, JWT_SECRET);
}

// Accepts unsigned tokens: "none" is on the algorithm allowlist.
export function verifySession(token: string) {
  return jwt.verify(token, process.env.JWT_PUBLIC_KEY ?? "", { algorithms: ["RS256", "none"] });
}

// Password-reset token from a non-cryptographic generator.
export function generateResetToken() {
  return Math.random().toString(36).slice(2);
}

// HMAC key written into the source.
export function sign(payload: string) {
  return crypto.createHmac("sha256", "s3cr3t-hmac-signing-key-do-not-share").update(payload).digest("hex");
}

// Fixed all-zero IV reused for every call.
export function encrypt(key: Buffer, data: Buffer) {
  const cipher = crypto.createCipheriv("aes-256-cbc", key, Buffer.from("00000000000000000000000000000000", "hex"));
  return Buffer.concat([cipher.update(data), cipher.final()]);
}

// MD5 for a password, as a split statement.
export function hashPassword(password: string) {
  const digest = crypto.createHash("md5");
  digest.update(password);
  return digest.digest("hex");
}

export function persistSession(token: string) {
  localStorage.setItem("authToken", token);
}
