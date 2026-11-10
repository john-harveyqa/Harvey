import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import receipt from "../../sample-report/sample-pdf.receipt.json";

// The sample-report PDF request, through the real POST handler (GitLab #410). Only the two
// boundaries in boundaries.ts are substituted: Resend's HTTP API and the read of the PDF. Nothing
// here can send mail: the stand-in transport refuses any key it did not issue and any address
// outside the reserved .invalid domain, and a test below proves it refuses.

const FAKE_KEY = "test-key-issued-by-route-test";
const OPERATOR = "operator@harvey.invalid";
const PDF = readFileSync(fileURLToPath(new URL("../../../public/harvey-sample-report.pdf", import.meta.url)));

interface Sent { apiKey: string; body: { from: string; to: string[]; subject: string; html: string; reply_to?: string; attachments?: { filename: string; content: string }[] }; idempotencyKey: string; signal?: AbortSignal }
type Outcome = number | "network" | "hang";

const transport = vi.hoisted(() => ({
  sent: [] as unknown[],
  outcomes: {} as Record<string, unknown>,
  pdf: (() => { throw new Error("unset"); }) as () => Uint8Array,
}));
const sent = transport.sent as Sent[];

function refuseRealMail(apiKey: string, to: string[]) {
  if (apiKey !== FAKE_KEY) throw new Error("test transport refused a key it did not issue");
  for (const address of to) if (!address.endsWith(".invalid")) throw new Error(`test transport refused a non-reserved address`);
}

vi.mock("./boundaries", () => ({
  readSamplePdf: () => transport.pdf(),
  postResendEmail: async (apiKey: string, body: Sent["body"], idempotencyKey: string, signal?: AbortSignal) => {
    refuseRealMail(apiKey, body.to);
    transport.sent.push({ apiKey, body, idempotencyKey, signal });
    const outcome = (transport.outcomes[body.to.includes(OPERATOR) ? "operator" : "requester"] ?? 200) as Outcome;
    if (outcome === "network") throw new TypeError("fetch failed");
    if (outcome === "hang") return new Promise<Response>((_, reject) => signal!.addEventListener("abort", () => reject(signal!.reason)));
    return Response.json(outcome === 200 ? { id: "resend-message-1" } : { statusCode: outcome, name: "validation_error", message: `rejected ${body.to[0]}` }, { status: outcome });
  },
}));

const { POST } = await import("./route");
const { deliverSamplePdf } = await import("./sample-pdf");

let caller = 0;
const request = (payload: unknown) => POST(new Request("https://harvey.invalid/api/scan", {
  method: "POST",
  // The handler rate-limits per address; every request here is its own caller.
  headers: { "Content-Type": "application/json", "x-forwarded-for": `198.51.100.${++caller}` },
  body: typeof payload === "string" ? payload : JSON.stringify(payload),
}));
const pdfRequest = (email = "reader@harvey.invalid") => request({ kind: "sample-report-pdf", email });
const logged = () => vi.mocked(console.log).mock.calls.map((call) => JSON.parse(String(call[0])) as Record<string, unknown>);

beforeEach(() => {
  sent.length = 0;
  transport.outcomes = {};
  transport.pdf = () => PDF;
  vi.stubEnv("RESEND_API_KEY", FAKE_KEY);
  vi.stubEnv("SCAN_NOTIFY_TO", OPERATOR);
  vi.stubEnv("RESEND_FROM", "Harvey <sender@harvey.invalid>");
  vi.spyOn(console, "log").mockImplementation(() => {});
  vi.spyOn(console, "error").mockImplementation(() => {});
});
afterEach(() => { vi.unstubAllEnvs(); vi.restoreAllMocks(); });

describe("POST /api/scan, kind sample-report-pdf", () => {
  it("attaches the committed PDF and succeeds only because that send was accepted", async () => {
    const response = await pdfRequest();
    const body = await response.json() as { ok: boolean; requestId: string };
    expect(response.status).toBe(200);
    expect(body).toEqual({ ok: true, requestId: expect.stringMatching(/^[0-9a-f-]{13}$/) });

    const [delivery, record] = sent;
    expect(sent).toHaveLength(2);
    expect(delivery!.body.to).toEqual(["reader@harvey.invalid"]);
    expect(delivery!.body.attachments).toHaveLength(1);
    const attachment = Buffer.from(delivery!.body.attachments![0]!.content, "base64");
    expect(delivery!.body.attachments![0]!.filename).toBe("harvey-sample-report.pdf");
    expect(attachment.equals(PDF)).toBe(true);
    expect(createHash("sha256").update(attachment).digest("hex")).toBe(receipt.pdfSha256);
    expect(attachment.byteLength).toBe(receipt.pdfBytes);
    expect(delivery!.signal).toBeInstanceOf(AbortSignal);

    expect(record!.body.to).toEqual([OPERATOR]);
    expect(record!.body.attachments).toBeUndefined();
    expect(record!.body.html).toContain(body.requestId);
    expect(record!.body.html).toContain("resend-message-1");
  });

  it("refuses invalid input before it reads the file or sends anything", async () => {
    for (const payload of [{ kind: "sample-report-pdf", email: "not-an-email" }, { kind: "sample-report-pdf" }, "{not json"]) {
      const response = await request(payload);
      expect(response.status).toBe(400);
    }
    expect(sent).toHaveLength(0);
  });

  it("never reports success for a missing or substituted attachment, and sends nothing", async () => {
    transport.pdf = () => { throw Object.assign(new Error("ENOENT: no such file"), { code: "ENOENT" }); };
    const missing = await pdfRequest();
    expect(missing.status).toBe(500);
    expect(await missing.json()).toMatchObject({ retryable: false });

    transport.pdf = () => Buffer.from("%PDF-1.4 some other document");
    const substituted = await pdfRequest();
    expect(substituted.status).toBe(500);
    expect(sent).toHaveLength(0);
    expect(logged().map((event) => event.event)).toEqual(["sample-pdf-asset-unreadable", "sample-pdf-asset-mismatch"]);
  });

  it.each([
    [422, 502, false],
    [403, 502, false],
    [429, 503, true],
    [500, 503, true],
    ["network", 503, true],
  ] as const)("turns a Resend %s into HTTP %i (retryable %s) and never records it as delivered", async (outcome, status, retryable) => {
    transport.outcomes = { requester: outcome };
    const response = await pdfRequest();
    expect(response.status).toBe(status);
    expect(await response.json()).toMatchObject({ retryable, requestId: expect.any(String), error: expect.any(String) });
    // The operator record is sent only after an accepted delivery, so it cannot stand in for one.
    expect(sent.map((mail) => mail.body.to[0])).toEqual(["reader@harvey.invalid"]);
  });

  it.each([500, 422, "network"] as const)("keeps a delivered PDF a success when the operator record gets %s", async (outcome) => {
    transport.outcomes = { operator: outcome };
    const response = await pdfRequest();
    expect(response.status).toBe(200);
    expect(sent).toHaveLength(2);
    expect(logged().map((event) => event.event)).toEqual(["sample-pdf-delivery-accepted", outcome === "network" ? "sample-pdf-record-unreachable" : "sample-pdf-record-rejected"]);
  });

  it("gives a retry of the same request the same idempotency key, and a different request a different one", async () => {
    await pdfRequest("first@harvey.invalid");
    await pdfRequest("first@harvey.invalid");
    await pdfRequest("second@harvey.invalid");
    const keys = sent.filter((mail) => mail.body.attachments).map((mail) => mail.idempotencyKey);
    expect(keys[0]).toBe(keys[1]);
    expect(keys[2]).not.toBe(keys[0]);
    expect(keys[0]).toMatch(/^sample-report-pdf\/[0-9a-f]{64}$/);
  });

  it("is a transactional email: no promotion, no marketing consent, and nothing personal in the logs", async () => {
    await pdfRequest("reader@harvey.invalid");
    const [delivery, record] = sent;
    expect(delivery!.body.html).toContain("synthetic example");
    expect(delivery!.body.html).toContain("not a client engagement");
    expect(delivery!.body.html).toContain("only email you will get from this request");
    expect(delivery!.body.html).toContain("https://harvey-qa.com/data-handling");
    expect(delivery!.body.html).not.toMatch(/free scan|#scan|pricing|<a /i);

    expect(record!.body.html).toContain("not consent to marketing contact");
    // A reply-to on the record would turn "reply" into a message to the requester.
    expect(record!.body.reply_to).toBeUndefined();
    expect(record!.body.subject).not.toContain("reader@harvey.invalid");

    const output = JSON.stringify([...vi.mocked(console.log).mock.calls, ...vi.mocked(console.error).mock.calls]);
    for (const secret of ["reader@harvey.invalid", OPERATOR, FAKE_KEY, delivery!.body.attachments![0]!.content.slice(0, 64)]) expect(output).not.toContain(secret);
    expect(logged()[0]).toMatchObject({ event: "sample-pdf-delivery-accepted", messageId: "resend-message-1", attachmentSha256: receipt.pdfSha256, attachmentBytes: PDF.byteLength });
  });

  it("does not log the address a Resend rejection quotes back", async () => {
    transport.outcomes = { requester: 422 };
    await pdfRequest("typo@harvey.invalid");
    expect(logged()).toEqual([expect.objectContaining({ event: "sample-pdf-delivery-rejected", status: 422, resendError: "validation_error", retryable: false })]);
    expect(JSON.stringify(logged())).not.toContain("typo@harvey.invalid");
  });

  it("answers 503 before any read or send when the intake is not configured", async () => {
    vi.stubEnv("RESEND_API_KEY", "");
    const response = await pdfRequest();
    expect(response.status).toBe(503);
    expect(sent).toHaveLength(0);
  });
});

describe("the sample-report delivery's bounded wait", () => {
  it("gives up on a send that never answers and reports it as retryable", async () => {
    transport.outcomes = { requester: "hang" };
    const events: Record<string, unknown>[] = [];
    const delivering = deliverSamplePdf(
      { email: "reader@harvey.invalid", from: "Harvey <sender@harvey.invalid>", notifyTo: OPERATOR },
      {
        readPdf: () => PDF,
        send: async (body, key, signal) => (await import("./boundaries")).postResendEmail(FAKE_KEY, body, key, signal),
        log: (event) => events.push(event),
        deliveryTimeoutMs: 20,
      },
    );
    // Without the bound this promise never settles. Fail on that here, not at the suite's timeout.
    let watchdog: ReturnType<typeof setTimeout> | undefined;
    const result = await Promise.race([delivering, new Promise<null>((resolve) => { watchdog = setTimeout(() => resolve(null), 5_000); })]);
    clearTimeout(watchdog);
    if (!result) throw new Error("the delivery never gave up on a send that never answers");
    expect(result.status).toBe(503);
    expect(result.body).toMatchObject({ retryable: true });
    expect(events).toEqual([expect.objectContaining({ event: "sample-pdf-delivery-unreachable", error: "TimeoutError" })]);
    expect(sent).toHaveLength(1);
  });
});

describe("the stand-in mail transport", () => {
  it("refuses a real key and a real address, so no test here can send mail", () => {
    expect(() => refuseRealMail("re_live_looking_key", ["reader@harvey.invalid"])).toThrow("did not issue");
    expect(() => refuseRealMail(FAKE_KEY, ["someone@example.com"])).toThrow("non-reserved address");
    expect(() => refuseRealMail(FAKE_KEY, ["reader@harvey.invalid"])).not.toThrow();
  });
});
