// OWASP Next.js Security CS, "Choose a CSP compatible with the rendering model": the benign twin of
// nonce-constant.ts. A fresh random nonce is generated for each response, as the Next.js CSP guide shows.
import { randomUUID } from "node:crypto";

export function withCsp(headers: Headers): Headers {
  const nonce = Buffer.from(randomUUID()).toString("base64");
  headers.set(
    "Content-Security-Policy",
    `default-src 'self'; script-src 'self' 'nonce-${nonce}' 'strict-dynamic'; object-src 'none'`,
  );
  headers.set("x-nonce", nonce);
  return headers;
}
