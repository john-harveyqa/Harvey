import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { evaluateSmoke, probeRedirects, smokeFailed, type SmokeInput } from "./site-smoke.js";

// The fixtures below are the states MEASURED against real servers on 2026-07-28 while #1308 was
// open, not invented shapes: production (a six-day-old build), a fresh build with the Resend env
// vars unset, and the same build with them set.

const HEALTHY: SmokeInput = {
  declared: ["/", "/pricing"],
  served: ["/", "/pricing"],
  routes: [
    { path: "/", status: 200 },
    { path: "/pricing", status: 200 },
  ],
  redirects: [{ path: "/intake", status: 307, destination: "/#scan", location: "/#scan", finalStatus: 200 }],
  readiness: { status: 200, configured: true, sandboxSender: false },
  validation: { status: 400 },
};

function check(input: SmokeInput, name: string) {
  const found = evaluateSmoke(input).find((c) => c.name.startsWith(name));
  if (!found) throw new Error(`no check named ${name}`);
  return found;
}

describe("evaluateSmoke", () => {
  it("passes a deployment that serves what the repo declares with lead capture live", () => {
    expect(smokeFailed(evaluateSmoke(HEALTHY))).toBe(false);
  });

  it("fails, naming each dead route, when the deployment predates them (the #1308 production state)", () => {
    const stale: SmokeInput = {
      ...HEALTHY,
      served: ["/"],
      routes: [
        { path: "/", status: 200 },
        { path: "/pricing", status: 404 },
      ],
    };
    expect(smokeFailed(evaluateSmoke(stale))).toBe(true);
    expect(check(stale, "declared routes").detail).toContain("/pricing → 404");
    // Naming the drift is the point: a bare "3 checks failed" would not tell the operator the
    // deployment is behind main rather than the pages being deleted.
    expect(check(stale, "deployed sitemap").detail).toContain("/pricing");
    expect(check(stale, "deployed sitemap").detail).toContain("deployment is behind main");
  });

  it("fails when the Resend env vars are unset — every lead is being rejected", () => {
    const unconfigured: SmokeInput = { ...HEALTHY, readiness: { status: 503, configured: false, sandboxSender: true } };
    expect(smokeFailed(evaluateSmoke(unconfigured))).toBe(true);
    expect(check(unconfigured, "/api/scan is configured").detail).toContain("RESEND_API_KEY");
  });

  it("reports a deployment with no readiness handler as UNKNOWN, not as configured", () => {
    // The distinction the coverage guard exists for: 405-with-no-body means this build has no
    // answer to give. Reading it as "not configured" would be a guess; reading it as
    // "configured" would be a silent pass over an unmeasured state.
    const noProbe: SmokeInput = { ...HEALTHY, readiness: { status: 405, configured: null, sandboxSender: null } };
    expect(smokeFailed(evaluateSmoke(noProbe))).toBe(true);
    expect(check(noProbe, "/api/scan is configured").detail).toContain("UNKNOWN");
    expect(check(noProbe, "/api/scan is configured").detail).not.toContain("RESEND_API_KEY");
  });

  it("fails on the sandbox sender — the operator is notified while the prospect gets nothing", () => {
    // A lead path that is healthy from every angle except the prospect's: 200 to the form, the
    // operator notification delivered, and the confirmation dropped by Resend with no error.
    const sandbox: SmokeInput = { ...HEALTHY, readiness: { status: 200, configured: true, sandboxSender: true } };
    expect(smokeFailed(evaluateSmoke(sandbox))).toBe(true);
    expect(check(sandbox, "requester confirmations").detail).toContain("silently dropped");
  });

  it("reports an unmeasured sender as UNKNOWN rather than assuming it is verified", () => {
    const noSenderProbe: SmokeInput = { ...HEALTHY, readiness: { status: 200, configured: true, sandboxSender: null } };
    expect(smokeFailed(evaluateSmoke(noSenderProbe))).toBe(true);
    expect(check(noSenderProbe, "requester confirmations").detail).toContain("UNKNOWN");
  });

  it("fails when the handler stops validating, so a broken form is not read as a healthy one", () => {
    const noValidation: SmokeInput = { ...HEALTHY, validation: { status: 500 } };
    expect(smokeFailed(evaluateSmoke(noValidation))).toBe(true);
    expect(check(noValidation, "/api/scan rejects").detail).toContain("got 500");
  });

  it("fails when a declared redirect 404s — the exact symptom #1308 was filed for", () => {
    // /intake 404ed in production for days while the sitemap, the route probes and the readiness
    // probe were all green, because a redirect source appears in none of them.
    const deadRedirect: SmokeInput = { ...HEALTHY, redirects: [{ path: "/intake", status: 404, destination: "/#scan", location: null }] };
    expect(smokeFailed(evaluateSmoke(deadRedirect))).toBe(true);
    expect(check(deadRedirect, "declared redirects").detail).toContain("/intake → 404");
  });

  it("fails when a redirect stops redirecting and answers 200 instead", () => {
    // Not pedantry: a 200 at a redirect source means something else has taken the path over, and
    // the destination the repo declares is no longer where a visitor lands.
    const swallowed: SmokeInput = { ...HEALTHY, redirects: [{ path: "/intake", status: 200, destination: "/#scan", location: null }] };
    expect(smokeFailed(evaluateSmoke(swallowed))).toBe(true);
    expect(check(swallowed, "declared redirects").detail).toContain("/intake → 200");
  });

  it("fails when the deployment serves a route the repo no longer declares", () => {
    const extra: SmokeInput = { ...HEALTHY, served: ["/", "/pricing", "/retired"] };
    expect(smokeFailed(evaluateSmoke(extra))).toBe(true);
    expect(check(extra, "deployed sitemap").detail).toContain("/retired");
  });
});

// #1290: probeRedirects against an owned local origin. Every redirect source answers 302, so the
// initial status is identical across cases — only the Location and the destination chain differ.
describe("probeRedirects", () => {
  let server: Server;
  let base: string;

  beforeAll(async () => {
    const routes: Record<string, { status: number; location?: string }> = {
      "/ok": { status: 302, location: "/healthy" },
      "/ok-hop": { status: 302, location: "/hop" },
      "/wrong": { status: 302, location: "/elsewhere" },
      "/nolocation": { status: 302 },
      "/loop": { status: 302, location: "/loop-a" },
      "/dead": { status: 302, location: "/gone" },
      "/offsite": { status: 302, location: "/hop-off" },
      "/hop-off": { status: 302, location: "https://example.invalid/healthy" },
      "/served": { status: 200 },
      "/healthy": { status: 200 },
      "/elsewhere": { status: 200 },
      "/hop": { status: 302, location: "/healthy" },
      "/loop-a": { status: 302, location: "/loop-b" },
      "/loop-b": { status: 302, location: "/loop-a" },
      "/gone": { status: 404 },
    };
    server = createServer((req, res) => {
      const route = routes[req.url ?? ""] ?? { status: 404 };
      res.writeHead(route.status, route.location ? { Location: route.location } : {});
      res.end();
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  });
  afterAll(() => new Promise<void>((resolve) => server.close(() => resolve())));

  async function probe(source: string, destination: string) {
    const [result] = await probeRedirects(base, [{ source, destination }]);
    if (!result) throw new Error("no probe result");
    return result;
  }

  it("accepts a redirect whose Location is the declared destination and which serves 200", async () => {
    const r = await probe("/ok", "/healthy");
    expect(r).toMatchObject({ status: 302, location: "/healthy", finalStatus: 200 });
    expect(r.error).toBeUndefined();
  });

  it("follows a bounded same-origin chain to a healthy terminal", async () => {
    const r = await probe("/ok-hop", "/hop");
    expect(r.error).toBeUndefined();
    expect(r.finalStatus).toBe(200);
  });

  it("rejects a Location that differs from the declared destination, naming both", async () => {
    const r = await probe("/wrong", "/healthy");
    expect(r.status).toBe(302);
    expect(r.error).toContain("/elsewhere");
    expect(r.error).toContain("/healthy");
  });

  it("rejects a missing Location", async () => {
    expect((await probe("/nolocation", "/healthy")).error).toContain("no Location");
  });

  it("rejects a redirect loop", async () => {
    expect((await probe("/loop", "/loop-a")).error).toContain("loop");
  });

  it("rejects a terminal failure at the declared destination", async () => {
    const r = await probe("/dead", "/gone");
    expect(r.error).toContain("404");
    expect(r.finalStatus).toBe(404);
  });

  it("rejects a source that is not a redirect", async () => {
    expect((await probe("/served", "/healthy")).error).toContain("not a redirect");
  });

  it("rejects a chain that leaves the declared destination origin", async () => {
    expect((await probe("/offsite", "/hop-off")).error).toContain("leaves declared destination origin");
  });

  it("turns every negative into a failed smoke check and the positive into a pass", async () => {
    const bad = await probeRedirects(base, [
      { source: "/wrong", destination: "/healthy" },
      { source: "/loop", destination: "/loop-a" },
      { source: "/dead", destination: "/gone" },
    ]);
    expect(check({ ...HEALTHY, redirects: bad }, "declared redirects").status).toBe("fail");
    const good = await probeRedirects(base, [{ source: "/ok", destination: "/healthy" }]);
    expect(check({ ...HEALTHY, redirects: good }, "declared redirects").status).toBe("pass");
  });
});
