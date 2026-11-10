import { createHash, randomUUID } from "node:crypto";
import receipt from "../../sample-report/sample-pdf.receipt.json";
import { SUPPORT_EMAIL } from "../../lib/constants";

// The sample-report PDF request (GitLab #410). The requester asked for one thing, the PDF, so
// sending it is the leg that decides the response. The record Harvey keeps is auxiliary and can
// never turn a failed delivery into a success or a delivered PDF into a failure.
//
// It is a transactional email: no promotional content, no mailing list, and the operator record
// says so in its own body. The page that submits this request states the same thing
// (SampleReportClient.tsx) and /data-handling carries the commitment.

const SAMPLE_PDF_FILENAME = "harvey-sample-report.pdf";

const esc = (s: string) => s.replace(/[<>&]/g, (c) => ({ "<": "&lt;", ">": "&gt;", "&": "&amp;" })[c] as string);
const sha256 = (value: string | Uint8Array) => createHash("sha256").update(value).digest("hex");

type Send = (body: Record<string, unknown>, idempotencyKey: string, signal: AbortSignal) => Promise<Response>;

interface SamplePdfDeps {
  readPdf: () => Uint8Array;
  send: Send;
  /** Never receives an address, a message body, a key or attachment content. */
  log: (event: Record<string, unknown>) => void;
  deliveryTimeoutMs?: number;
  recordTimeoutMs?: number;
}

interface SamplePdfResult {
  status: number;
  body: { ok: true; requestId: string } | { error: string; retryable: boolean; requestId: string };
}

// Resend's error body carries a machine-readable `name`; its `message` can quote the address.
async function resendErrorName(res: Response): Promise<string | null> {
  const body = (await res.json().catch(() => null)) as { name?: unknown } | null;
  return typeof body?.name === "string" ? body.name : null;
}

export async function deliverSamplePdf(
  request: { email: string; from: string; notifyTo: string },
  deps: SamplePdfDeps,
): Promise<SamplePdfResult> {
  // Random per request, so it identifies this request in logs and to support without being
  // derived from the address.
  const requestId = randomUUID().slice(0, 13);
  const failed = (status: number, error: string, retryable: boolean): SamplePdfResult => ({
    status,
    body: { error, retryable, requestId },
  });
  const ours = `Something went wrong on our side. Please email us at ${SUPPORT_EMAIL}, quote reference ${requestId}, and we'll send the PDF.`;

  let pdf: Uint8Array;
  try {
    pdf = deps.readPdf();
  } catch (err) {
    deps.log({ event: "sample-pdf-asset-unreadable", requestId, error: err instanceof Error ? err.name : "unknown" });
    return failed(500, ours, false);
  }
  const attachmentSha256 = sha256(pdf);
  if (attachmentSha256 !== receipt.pdfSha256) {
    deps.log({ event: "sample-pdf-asset-mismatch", requestId, expectedSha256: receipt.pdfSha256, attachmentSha256, attachmentBytes: pdf.byteLength });
    return failed(500, ours, false);
  }

  const delivery = {
    from: request.from,
    to: [request.email],
    subject: "Your Harvey sample report (synthetic example)",
    html:
      `<p>Here is the Harvey sample report you asked for at harvey-qa.com/sample-report.</p>` +
      `<p>It is a synthetic example. The code it audits is an app Harvey wrote to test its own scanners, with defects` +
      ` planted on purpose, and the findings are real output of Harvey's audit pipeline on that code. It is not a client` +
      ` engagement and it says nothing about any live system.</p>` +
      `<p>This is the only email you will get from this request. Your address was not added to a mailing list.` +
      ` How we handle it: https://harvey-qa.com/data-handling</p>` +
      `<p>Harvey, harvey-qa.com</p>`,
    attachments: [{ filename: SAMPLE_PDF_FILENAME, content: Buffer.from(pdf).toString("base64") }],
  };
  // The key is a digest of the exact request, so a retry of the same request reuses it (Resend
  // sends once) and any change to the address, sender, wording or PDF makes a new one.
  const deliveryKey = `sample-report-pdf/${sha256(JSON.stringify(delivery))}`;

  let res: Response;
  try {
    res = await deps.send(delivery, deliveryKey, AbortSignal.timeout(deps.deliveryTimeoutMs ?? 10_000));
  } catch (err) {
    const name = err instanceof Error ? err.name : "unknown";
    deps.log({ event: "sample-pdf-delivery-unreachable", requestId, error: name, attachmentSha256 });
    return failed(503, `We couldn't reach our email provider just now. Please try again in a minute, or email us at ${SUPPORT_EMAIL}.`, true);
  }
  if (!res.ok) {
    // 429 and 5xx clear on their own; any other 4xx will be refused again however often it is retried.
    const retryable = res.status === 429 || res.status >= 500;
    deps.log({ event: "sample-pdf-delivery-rejected", requestId, status: res.status, resendError: await resendErrorName(res), retryable, attachmentSha256 });
    return retryable
      ? failed(503, `Our email provider is busy just now. Please try again in a minute, or email us at ${SUPPORT_EMAIL}.`, true)
      : failed(502, `We couldn't send the PDF to that address. Please check it, or email us at ${SUPPORT_EMAIL} and quote reference ${requestId}.`, false);
  }
  const accepted = (await res.json().catch(() => null)) as { id?: unknown } | null;
  const messageId = typeof accepted?.id === "string" ? accepted.id : null;
  deps.log({ event: "sample-pdf-delivery-accepted", requestId, messageId, attachmentSha256, attachmentBytes: pdf.byteLength });

  const record = {
    from: request.from,
    to: [request.notifyTo],
    subject: `Sample-report PDF request ${requestId}`,
    html:
      `<h2>Sample-report PDF request</h2>` +
      `<p><b>Reference:</b> ${requestId}</p>` +
      `<p><b>Resend message:</b> ${messageId ? esc(messageId) : "(not returned)"}</p>` +
      `<p><b>Requester:</b> ${esc(request.email)}</p>` +
      `<p>Operational record only, kept so we can help if the PDF does not arrive. The requester asked for the PDF and` +
      ` nothing else. This is not consent to marketing contact: do not add the address to a list and do not follow up` +
      ` unless they write to us.</p>`,
  };
  try {
    const recorded = await deps.send(record, `sample-report-pdf-record/${requestId}`, AbortSignal.timeout(deps.recordTimeoutMs ?? 5_000));
    if (!recorded.ok) deps.log({ event: "sample-pdf-record-rejected", requestId, status: recorded.status, resendError: await resendErrorName(recorded) });
  } catch (err) {
    deps.log({ event: "sample-pdf-record-unreachable", requestId, error: err instanceof Error ? err.name : "unknown" });
  }
  return { status: 200, body: { ok: true, requestId } };
}
