import bcrypt from "bcrypt";

// TRUE NEGATIVE (N-BCRYPT-PASSWORD-TWIN, GitLab #1090): the benign twin of lib/pw.js for
// harvey-weak-hash-security. The same password-hashing function, but through bcrypt — a salted,
// work-factored password hash. The rule matches only createHash("md5"/"sha1") whose input or
// digest is named like a secret; there is no MD5/SHA-1 here to match.
export async function hashPassword(password) {
  return bcrypt.hash(password, 12);
}

export async function verifyPassword(password, hash) {
  return bcrypt.compare(password, hash);
}
