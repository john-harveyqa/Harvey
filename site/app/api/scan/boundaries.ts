import fs from "node:fs";
import path from "node:path";

// The two places /api/scan reaches outside its own process: Resend's HTTP API and one file on disk.
// They live here so route.test.ts can substitute exactly these and run everything else for real.

/** One send. A Resend rejection is an HTTP 4xx/5xx response, not a thrown error: read the result. */
export function postResendEmail(
  apiKey: string,
  body: Record<string, unknown>,
  idempotencyKey: string,
  signal?: AbortSignal,
): Promise<Response> {
  return fetch("https://api.resend.com/emails", {
    method: "POST",
    headers: {
      Authorization: `Bearer ${apiKey}`,
      "Content-Type": "application/json",
      "Idempotency-Key": idempotencyKey.slice(0, 256),
    },
    body: JSON.stringify(body),
    signal,
  });
}

// GitLab #410: the function's working directory on Vercel is the site root (the launcher calls
// process.chdir(__dirname)), and next.config.mjs names this file in outputFileTracingIncludes so it
// is packaged with the /api/scan function whatever shape this expression takes.
const SAMPLE_PDF_PATH = path.join(process.cwd(), "public", "harvey-sample-report.pdf");

export function readSamplePdf(): Uint8Array {
  return fs.readFileSync(SAMPLE_PDF_PATH);
}
