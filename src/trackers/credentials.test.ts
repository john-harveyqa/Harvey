import { afterEach, describe, expect, it, vi } from "vitest";
import { AzureDevOpsTracker } from "./azure-devops.js";
import { GitHubTracker } from "./github.js";
import { GitLabTracker } from "./gitlab.js";
import { TrackerError, trackerFetch } from "./http.js";
import { JiraTracker } from "./jira.js";
import { LinearTracker } from "./linear.js";
import type { Tracker } from "./types.js";

// The security-relevant contract for issue #22: a tracker adapter is handed a per-engagement
// PAT/OAuth token by the caller, must USE it to authenticate, but must NEVER let the raw token
// escape into a log line, an error message, or a serialization. These tests assert both halves.

const TOKEN = "SUPER-SECRET-PAT-do-not-leak-0xDEADBEEF";

// Each adapter, constructed with TOKEN, plus an assertion the token reached the Authorization header
// (so we know the "no leak" result isn't just because the token was never used).
const adapters: { name: string; make: (fetchImpl: typeof fetch) => Tracker; tokenSent: (auth: string) => boolean }[] = [
  {
    name: "GitHubTracker",
    make: (fetchImpl) => new GitHubTracker({ token: TOKEN, owner: "acme", repo: "app", fetchImpl }),
    tokenSent: (auth) => auth === `Bearer ${TOKEN}`,
  },
  {
    name: "JiraTracker",
    make: (fetchImpl) =>
      new JiraTracker({ baseUrl: "https://acme.atlassian.net", email: "a@acme.com", apiToken: TOKEN, projectKey: "AUD", fetchImpl }),
    tokenSent: (auth) => auth.startsWith("Basic ") && Buffer.from(auth.slice(6), "base64").toString("utf8").includes(TOKEN),
  },
  {
    name: "AzureDevOpsTracker",
    make: (fetchImpl) => new AzureDevOpsTracker({ orgUrl: "https://dev.azure.com/acme", project: "Audit", pat: TOKEN, fetchImpl }),
    tokenSent: (auth) => auth.startsWith("Basic ") && Buffer.from(auth.slice(6), "base64").toString("utf8").includes(TOKEN),
  },
  {
    name: "GitLabTracker",
    make: (fetchImpl) => new GitLabTracker({ token: TOKEN, projectId: "acme/app", fetchImpl }),
    tokenSent: (auth) => auth === `Bearer ${TOKEN}`,
  },
  {
    name: "LinearTracker",
    make: (fetchImpl) => new LinearTracker({ apiKey: TOKEN, teamId: "team-1", fetchImpl }),
    tokenSent: (auth) => auth === TOKEN, // Linear sends the API key verbatim, no Bearer prefix
  },
];

const consoleMethods = ["log", "info", "warn", "error", "debug"] as const;

function serializedErrorSurfaces(error: unknown): string[] {
  const candidate = error as Error & { responseBody?: string };
  return [candidate.message, candidate.stack ?? "", candidate.responseBody ?? "", JSON.stringify(candidate)];
}

afterEach(() => vi.restoreAllMocks());

describe.each(adapters)("$name credential handling", ({ make, tokenSent }) => {
  it("does not expose the token via JSON serialization of the adapter instance", () => {
    const tracker = make(vi.fn() as unknown as typeof fetch);
    expect(JSON.stringify(tracker)).not.toContain(TOKEN);
  });

  it("sends the token in the Authorization header (proving it is actually used)", async () => {
    let seenAuth = "";
    const fetchImpl = vi.fn(async (_url: string | URL, init?: RequestInit) => {
      seenAuth = (init?.headers as Record<string, string>)?.Authorization ?? "";
      // Superset body: fields for every adapter's createEpic parse path (GitHub/Jira/Azure/GitLab REST +
      // Linear GraphQL) so createEpic resolves for all of them from one canned response.
      return new Response(
        JSON.stringify({
          number: 1,
          id: 1,
          key: "AUD-1",
          html_url: "https://tracker.invalid/issues/1",
          body: null,
          iid: 1,
          web_url: "https://tracker.invalid/issues/1",
          _links: { html: { href: "https://tracker.invalid/issues/1" } },
          data: { issueCreate: { success: true, issue: { id: "lin-1", url: "https://tracker.invalid/issues/1" } } },
        }),
      );
    }) as unknown as typeof fetch;

    await make(fetchImpl).createEpic({ title: "t", description: "d" });
    expect(tokenSent(seenAuth)).toBe(true);
  });

  it("never puts the token in a thrown error (message, stack, or serialized form)", async () => {
    const fetchImpl = vi.fn(async () => new Response("upstream said no", { status: 401 })) as unknown as typeof fetch;
    const tracker = make(fetchImpl);

    let err: unknown;
    try {
      await tracker.createEpic({ title: "t", description: "d" });
    } catch (e) {
      err = e;
    }
    expect(err).toBeInstanceOf(TrackerError); // adapters surface a typed HTTP error carrying only status/url/body
    expect((err as TrackerError).status).toBe(401);
    const error = err as Error;
    expect(error.message).not.toContain(TOKEN);
    expect(String(error.stack ?? "")).not.toContain(TOKEN);
    expect(JSON.stringify(error)).not.toContain(TOKEN);
  });

  it("redacts echoed credentials and their Authorization encoding from HTTP errors", async () => {
    let echoedAuthorization = "";
    const fetchImpl = vi.fn(async (_url: string | URL, init?: RequestInit) => {
      echoedAuthorization = (init?.headers as Record<string, string>)?.Authorization ?? "";
      return new Response(`upstream denied request containing ${TOKEN} and ${echoedAuthorization}`, { status: 401 });
    }) as unknown as typeof fetch;

    let err: unknown;
    try {
      await make(fetchImpl).createEpic({ title: "t", description: "d" });
    } catch (error) {
      err = error;
    }

    expect(err).toBeInstanceOf(TrackerError);
    expect((err as TrackerError).status).toBe(401);
    for (const surface of serializedErrorSurfaces(err)) {
      expect(surface).not.toContain(TOKEN);
      expect(surface).not.toContain(echoedAuthorization);
    }
    expect((err as Error).message).toContain("upstream denied request");
  });

  it("redacts echoed credentials from thrown fetch exceptions", async () => {
    let echoedAuthorization = "";
    const fetchImpl = vi.fn(async (_url: string | URL, init?: RequestInit) => {
      echoedAuthorization = (init?.headers as Record<string, string>)?.Authorization ?? "";
      throw new Error(`proxy refused ${TOKEN}; request header was ${echoedAuthorization}`);
    }) as unknown as typeof fetch;

    let err: unknown;
    try {
      await make(fetchImpl).createEpic({ title: "t", description: "d" });
    } catch (error) {
      err = error;
    }

    expect(err).toBeInstanceOf(Error);
    for (const surface of serializedErrorSurfaces(err)) {
      expect(surface).not.toContain(TOKEN);
      expect(surface).not.toContain(echoedAuthorization);
    }
    expect((err as Error).message).toContain("proxy refused");
  });

  it("sends the token for findByMarker and updateStory too (#50 additions)", async () => {
    const seenAuth: string[] = [];
    const fetchImpl = vi.fn(async (_url: string | URL, init?: RequestInit) => {
      seenAuth.push((init?.headers as Record<string, string>)?.Authorization ?? "");
      if (String(_url).includes("/api/v4/projects/") && String(_url).includes("/issues?")) return Response.json([]);
      // Superset body: an empty result set for every adapter's marker search shape, plus the Linear
      // GraphQL sub-objects its updateStory label-resolution path reads (team labels, label create,
      // issue update) — one canned response that satisfies findByMarker and updateStory for all five.
      return new Response(
        JSON.stringify({
          items: [], total_count: 0, incomplete_results: false, isLast: true,
          issues: [],
          workItems: [],
          data: String(init?.body).includes("issueLabelCreate") ? { issueLabelCreate: { success: true, issueLabel: { id: "lbl-1" } } }
            : String(init?.body).includes("issueUpdate") ? { issueUpdate: { success: true } }
              : { issues: { nodes: [], pageInfo: { hasNextPage: false } }, team: { labels: { nodes: [] } } },
        }),
      );
    }) as unknown as typeof fetch;

    const tracker = make(fetchImpl);
    expect(await tracker.findByMarker("<!-- epic-builder:acme/epic -->")).toBeNull();
    await tracker.updateStory("1", { body: "new body", labels: ["security"] });

    expect(seenAuth.length).toBeGreaterThan(0);
    for (const auth of seenAuth) expect(tokenSent(auth)).toBe(true);
  });

  it("never puts the token in a thrown error from findByMarker or updateStory", async () => {
    const fetchImpl = vi.fn(async () => new Response("upstream said no", { status: 401 })) as unknown as typeof fetch;
    const tracker = make(fetchImpl);

    for (const attempt of [
      () => tracker.findByMarker("<!-- epic-builder:acme/epic -->"),
      () => tracker.updateStory("1", { body: "new body" }),
    ]) {
      let err: unknown;
      try {
        await attempt();
      } catch (e) {
        err = e;
      }
      expect(err).toBeInstanceOf(TrackerError);
      const error = err as Error;
      expect(error.message).not.toContain(TOKEN);
      expect(String(error.stack ?? "")).not.toContain(TOKEN);
      expect(JSON.stringify(error)).not.toContain(TOKEN);
    }
  });

  it("never writes the token to the console during a failing call", async () => {
    const spies = consoleMethods.map((m) => vi.spyOn(console, m).mockImplementation(() => {}));
    const fetchImpl = vi.fn(async () => new Response("nope", { status: 403 })) as unknown as typeof fetch;

    await make(fetchImpl)
      .createEpic({ title: "t", description: "d" })
      .catch(() => {});

    for (const spy of spies) {
      for (const call of spy.mock.calls) {
        expect(JSON.stringify(call)).not.toContain(TOKEN);
      }
    }
  });
});

it("redacts configured credentials echoed by a successful GraphQL error response", async () => {
  let echoedAuthorization = "";
  const fetchImpl = vi.fn(async (_url: string | URL, init?: RequestInit) => {
    echoedAuthorization = (init?.headers as Record<string, string>)?.Authorization ?? "";
    return new Response(JSON.stringify({ errors: [{ message: `team lookup denied for ${TOKEN}; auth ${echoedAuthorization}` }] }));
  }) as unknown as typeof fetch;

  let err: unknown;
  try {
    await new LinearTracker({ apiKey: TOKEN, teamId: "team-1", fetchImpl }).createEpic({ title: "t", description: "d" });
  } catch (error) {
    err = error;
  }

  for (const surface of serializedErrorSurfaces(err)) {
    expect(surface).not.toContain(TOKEN);
    expect(surface).not.toContain(echoedAuthorization);
  }
  expect((err as Error).message).toContain("team lookup denied");
});

// 253-S1-1: a credential carried in the request URL itself. The real fetch refuses such a URL and puts
// the whole URL in its message, which used to reach stderr and the result files verbatim.
describe("credentials in the request URL (253-S1-1)", () => {
  const SECRET = "FAKESECRET789";
  const surfaces = async (run: () => Promise<unknown>): Promise<{ err: unknown; text: string[] }> => {
    let err: unknown;
    try { await run(); } catch (error) { err = error; }
    expect(err).toBeInstanceOf(Error);
    return { err, text: serializedErrorSurfaces(err) };
  };

  it("removes the user name and password from a transport error thrown by the real fetch", async () => {
    const { err, text } = await surfaces(() => trackerFetch(fetch, `https://svc:${SECRET}@127.0.0.1:1/graphql`, { method: "POST", headers: {} }));
    expect((err as Error).message).toMatch(/^POST https:\/\/127\.0\.0\.1:1\/graphql transport error: /);
    for (const surface of text) {
      expect(surface).not.toContain(SECRET);
      expect(surface).not.toContain("svc:");
    }
  });

  it("removes a percent-encoded password from an HTTP error's URL and echoed body", async () => {
    const encoded = encodeURIComponent(`${SECRET}/+`);
    const fetchImpl = vi.fn(async () => new Response(`proxy saw ${SECRET}/+ and ${encoded}`, { status: 502 })) as unknown as typeof fetch;
    const { err, text } = await surfaces(() => trackerFetch(fetchImpl, `https://svc:${encoded}@tracker.example.invalid/api`, { method: "GET", headers: {} }));
    expect(err).toBeInstanceOf(TrackerError);
    expect((err as TrackerError).url).toBe("https://tracker.example.invalid/api");
    for (const surface of text) expect(surface).not.toContain(SECRET);
  });

  it("removes it on the Linear write path too", async () => {
    const { text } = await surfaces(() => new LinearTracker({ apiKey: "k", teamId: "t", apiUrl: `https://svc:${SECRET}@127.0.0.1:1/graphql` }).createEpic({ title: "t", description: "d" }));
    for (const surface of text) expect(surface).not.toContain(SECRET);
  });
});

describe("short configured credential redaction", () => {
  const shortToken = "abc123";
  const headers = { "x-api-key": shortToken };

  it("redacts a short token echoed by an HTTP error", async () => {
    const fetchImpl = vi.fn(async () => new Response(`proxy echoed ${shortToken}`, { status: 401 })) as unknown as typeof fetch;

    let err: unknown;
    try {
      await trackerFetch(fetchImpl, "https://example.invalid", { method: "GET", headers });
    } catch (error) {
      err = error;
    }

    expect(err).toBeInstanceOf(TrackerError);
    expect((err as TrackerError).status).toBe(401);
    expect((err as Error).message).toContain("proxy echoed");
    for (const surface of serializedErrorSurfaces(err)) expect(surface).not.toContain(shortToken);
  });

  it("redacts a short token echoed by a thrown fetch exception", async () => {
    const fetchImpl = vi.fn(async () => {
      throw new Error(`proxy threw ${shortToken}`);
    }) as unknown as typeof fetch;

    let err: unknown;
    try {
      await trackerFetch(fetchImpl, "https://example.invalid", { method: "GET", headers });
    } catch (error) {
      err = error;
    }

    expect(err).toBeInstanceOf(Error);
    expect((err as Error).message).toContain("proxy threw");
    for (const surface of serializedErrorSurfaces(err)) expect(surface).not.toContain(shortToken);
  });

  it("redacts a short token echoed by a GraphQL error", async () => {
    const fetchImpl = vi.fn(async () => new Response(JSON.stringify({ errors: [{ message: `team lookup denied for ${shortToken}` }] }))) as unknown as typeof fetch;

    let err: unknown;
    try {
      await new LinearTracker({ apiKey: shortToken, teamId: "team-1", fetchImpl }).createEpic({ title: "t", description: "d" });
    } catch (error) {
      err = error;
    }

    expect(err).toBeInstanceOf(Error);
    for (const surface of serializedErrorSurfaces(err)) expect(surface).not.toContain(shortToken);
    expect((err as Error).message).toContain("team lookup denied");
  });
});
