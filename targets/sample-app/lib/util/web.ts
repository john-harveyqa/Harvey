export function readClientCookie(name: string): string | undefined {
  for (const part of document.cookie.split("; ")) {
    const eq = part.indexOf("=");
    if (part.slice(0, eq) === name) return decodeURIComponent(part.slice(eq + 1));
  }
  return undefined;
}

export function buildSessionCookie(name: string, value: string, maxAge: number): string {
  return `${name}=${encodeURIComponent(value)}; Path=/; Max-Age=${maxAge}; HttpOnly; SameSite=Lax`;
}

export function parseQuery(qs: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const pair of qs.replace(/^\?/, "").split("&")) {
    const [key, value] = pair.split("=");
    if (key) out[key] = value ?? "";
  }
  return out;
}

export function buildQuery(params: Record<string, string>): string {
  return Object.entries(params)
    .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`)
    .join("&");
}

export function publicUrl(base: string, bucket: string, path: string): string {
  return `${base}/storage/v1/object/public/${bucket}/${path}`;
}

export function fetchWithTimeout(url: string, ms: number): Promise<Response> {
  return Promise.race([
    fetch(url),
    new Promise<Response>((_, reject) => setTimeout(() => reject(new Error("timeout")), ms)),
  ]);
}

export async function withRetry<T>(fn: () => Promise<T>): Promise<T> {
  let delay = 100;
  for (let attempt = 0; attempt < 5; attempt++) {
    try {
      return await fn();
    } catch (err) {
      await new Promise((resolve) => setTimeout(resolve, delay));
      delay *= 2;
    }
  }
  throw new Error("unreachable");
}

export function copyText(text: string): void {
  const ta = document.createElement("textarea");
  ta.value = text;
  document.body.appendChild(ta);
  ta.select();
  document.execCommand("copy");
  document.body.removeChild(ta);
}

export const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export function isEmail(value: string): boolean {
  return EMAIL_RE.test(value);
}

export const flags = JSON.parse(process.env.FEATURE_FLAGS || "{}") as Record<string, boolean>;

export function decodeClaims(token: string): Record<string, unknown> {
  return JSON.parse(atob(token.split(".")[1]));
}
