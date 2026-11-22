import { afterEach, describe, expect, it, vi } from "vitest";
// @ts-expect-error -- plain .mjs Vercel function, no type declarations
import handler from "../intake-site/api/intake.mjs";

// GitLab #1736: intake-site/ had no suite, so the coverage census recorded it as not assessed. The
// function is plain request-in, response-out, so the light suite drives it directly and measures it.
// The mailer is a stubbed fetch: nothing is sent.
type Reply = { status: number; body: unknown };

async function submit(method: string, body?: Record<string, unknown>): Promise<Reply> {
  const reply: Reply = { status: 0, body: undefined };
  const res = { status(code: number) { reply.status = code; return res; }, json(value: unknown) { reply.body = value; return res; } };
  await (handler as (req: unknown, res: unknown) => Promise<void>)({ method, body }, res);
  return reply;
}

const REQUIRED = { name: "Ada", email: "ada@example.test", repo_url: "https://example.test/repo" };

afterEach(() => {
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("intake-site function", () => {
  it("accepts only POST", async () => {
    expect(await submit("GET")).toEqual({ status: 405, body: { error: "method not allowed" } });
  });

  it("pretends success for a filled honeypot and sends nothing", async () => {
    const fetch = vi.fn();
    vi.stubGlobal("fetch", fetch);
    expect(await submit("POST", { ...REQUIRED, website: "bot" })).toEqual({ status: 200, body: { ok: true } });
    expect(fetch).not.toHaveBeenCalled();
  });

  it("names every missing required field, treating whitespace as missing", async () => {
    expect(await submit("POST", { name: " ", repo_url: "x" })).toEqual({ status: 400, body: { error: "missing required fields: name, email" } });
    expect(await submit("POST")).toEqual({ status: 400, body: { error: "missing required fields: name, email, repo_url" } });
  });

  it("refuses to run without a mailer key rather than dropping the intake", async () => {
    vi.stubEnv("RESEND_API_KEY", "");
    expect(await submit("POST", REQUIRED)).toEqual({ status: 500, body: { error: "intake mailer is not configured" } });
  });

  it("mails every field as plain text, a blank as a dash, and replies to the submitter", async () => {
    vi.stubEnv("RESEND_API_KEY", "test-key");
    vi.stubEnv("INTAKE_TO", "operator@example.test");
    vi.stubEnv("INTAKE_FROM", "Intake <intake@example.test>");
    const fetch = vi.fn<(url: string, init: RequestInit) => Promise<Response>>(async () => new Response("{}", { status: 200 }));
    vi.stubGlobal("fetch", fetch);
    expect(await submit("POST", { ...REQUIRED, company: "Acme", tier: "paid" })).toEqual({ status: 200, body: { ok: true } });
    const [url, init] = fetch.mock.calls[0]!;
    expect(url).toBe("https://api.resend.com/emails");
    expect((init.headers as Record<string, string>).Authorization).toBe("Bearer test-key");
    const mail = JSON.parse(String(init.body)) as { from: string; to: string[]; reply_to: string; subject: string; text: string };
    expect(mail).toMatchObject({ from: "Intake <intake@example.test>", to: ["operator@example.test"], reply_to: "ada@example.test", subject: "Harvey intake — Acme" });
    expect(mail.text.split("\n")).toContain("Repository: https://example.test/repo");
    expect(mail.text.split("\n")).toContain("Tier interest: paid");
    expect(mail.text.split("\n")).toContain("Timeline: —");
    expect(mail).not.toHaveProperty("html");
  });

  it("reports a mailer failure as 502 instead of claiming the intake arrived", async () => {
    vi.stubEnv("RESEND_API_KEY", "test-key");
    vi.stubGlobal("fetch", vi.fn(async () => new Response("rate limited", { status: 429 })));
    vi.spyOn(console, "error").mockImplementation(() => {});
    expect(await submit("POST", REQUIRED)).toEqual({ status: 502, body: { error: "could not deliver intake email" } });
  });
});
