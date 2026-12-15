// OWASP Next.js Security CS, "Choose a CSP compatible with the rendering model": "A nonce must be
// unpredictable and unique for each response." This nonce is a module-level constant, so every response
// carries the same value and an attacker who reads it once can satisfy the policy forever.
const nonce = "Zm9vYmFyYmF6cXV4MTIzNA==";

export function withCsp(headers: Headers): Headers {
  headers.set(
    "Content-Security-Policy",
    `default-src 'self'; script-src 'self' 'nonce-${nonce}' 'strict-dynamic'; object-src 'none'`,
  );
  headers.set("x-nonce", nonce);
  return headers;
}
