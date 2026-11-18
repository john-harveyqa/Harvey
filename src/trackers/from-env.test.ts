import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";
import { readNamesSafe } from "../fs-walk.js";
import { GitHubTracker } from "./github.js";
import { GitLabTracker } from "./gitlab.js";
import { checkTrackerEndpoint, resolveTrackerFromEnv, TRACKER_KINDS, trackerFromEnv } from "./from-env.js";
import { TRACKER_INTAKE } from "./scoped-tokens.js";

const env = (values: Record<string, string>) => (name: string): string => {
  const value = values[name];
  if (!value) throw new Error(`${name} is required`);
  return value;
};

// Every variable any kind requires, with an https endpoint where the name says URL.
const FULL_ENV: Record<string, string> = Object.fromEntries(
  Object.values(TRACKER_INTAKE).flatMap((intake) => intake.envVars).map((name) => [name, name.endsWith("_URL") ? "https://tracker.example.invalid" : "fake"]),
);

describe("trackerFromEnv (#1383)", () => {
  afterEach(() => { vi.unstubAllEnvs(); vi.unstubAllGlobals(); });

  it("selects the adapter by kind from that tracker's own env contract", () => {
    expect(trackerFromEnv("github", env({ GITHUB_TOKEN: "t", GITHUB_OWNER: "o", GITHUB_REPO: "r" }))).toBeInstanceOf(GitHubTracker);
    expect(trackerFromEnv("gitlab", env({ GITLAB_TOKEN: "t", GITLAB_PROJECT_ID: "g/p" }))).toBeInstanceOf(GitLabTracker);
  });

  it("does not fall back to GitHub credentials for a GitLab run", () => {
    expect(() => trackerFromEnv("gitlab", env({ GITHUB_TOKEN: "t", GITHUB_OWNER: "o", GITHUB_REPO: "r" }))).toThrow("GITLAB_TOKEN is required");
  });

  it("rejects an unknown tracker instead of silently choosing one", () => {
    expect(() => trackerFromEnv("bitbucket", env({}))).toThrow(/expected github\|gitlab\|jira\|linear\|azure/);
  });

  // A self-managed engagement's token must reach its own host. fix-verify used to build the GitLab
  // adapter without GITLAB_BASE_URL, which sent that token to gitlab.com instead.
  it("sends a GitLab run to GITLAB_BASE_URL, not gitlab.com, when it is set", async () => {
    vi.stubEnv("GITLAB_BASE_URL", "https://gitlab.example.invalid/api/v4");
    const urls: string[] = [];
    vi.stubGlobal("fetch", async (url: string) => { urls.push(url); return Response.json({ id: 1 }); });
    await trackerFromEnv("gitlab", env({ GITLAB_TOKEN: "t", GITLAB_PROJECT_ID: "g/p" })).addComment("7", "note");
    expect(urls).toEqual(["https://gitlab.example.invalid/api/v4/projects/g%2Fp/issues/7/notes"]);
  });
});

// GitLab #1827: an endpoint override decides where the token goes. One test per variable, each
// through the factory a CLI uses, so dropping that kind's check fails its own row.
describe("endpoint overrides are https or loopback (GitLab #1827)", () => {
  afterEach(() => { vi.unstubAllEnvs(); });

  // Required variables arrive through requireEnv; optional ones are read from process.env.
  const CASES = [
    { kind: "gitlab", variable: "GITLAB_BASE_URL", optional: true },
    { kind: "linear", variable: "LINEAR_API_URL", optional: true },
    { kind: "jira", variable: "JIRA_BASE_URL", optional: false },
    { kind: "azure", variable: "AZURE_ORG_URL", optional: false },
  ] as const;
  const build = (kind: string, variable: string, optional: boolean, value: string) => {
    if (optional) vi.stubEnv(variable, value);
    return resolveTrackerFromEnv(kind, env({ ...FULL_ENV, [variable]: value }));
  };

  it.each(CASES)("refuses plain http to a remote host in $variable, naming the variable", ({ kind, variable, optional }) => {
    expect(() => build(kind, variable, optional, "http://tracker.example.invalid/api")).toThrow(new RegExp(`^${variable} must be an https URL`));
  });

  it.each(CASES)("refuses a non-http scheme in $variable", ({ kind, variable, optional }) => {
    expect(() => build(kind, variable, optional, "file:///etc/passwd")).toThrow(variable);
  });

  it.each(CASES)("accepts https and loopback http in $variable and reports the host the token goes to", ({ kind, variable, optional }) => {
    expect(build(kind, variable, optional, "https://tracker.example.invalid/x").endpoint).toBe("https://tracker.example.invalid");
    for (const host of ["127.0.0.1:8080", "[::1]:8080", "localhost:8080"]) {
      expect(build(kind, variable, optional, `http://${host}/x`).endpoint).toBe(`http://${host}`);
    }
  });

  it("names the variable but not the value of an unparseable URL", () => {
    expect(() => checkTrackerEndpoint("JIRA_BASE_URL", "lin_api_not_a_url")).toThrow(/^JIRA_BASE_URL is not a valid URL$/);
  });

  it("does not take a loopback-looking name on another host for loopback", () => {
    for (const value of ["http://127.0.0.1.example.invalid", "http://localhost.example.invalid", "http://127.0.0.2"]) {
      expect(() => checkTrackerEndpoint("GITLAB_BASE_URL", value)).toThrow(/must be an https URL/);
    }
  });

  // 253-S1-1: a credential in the URL itself would reach the adapter's request URL, and from there an
  // error message and the result files. Refused for every variable, and the error carries no part of it.
  const SECRET = "secret-value-0xFEED";
  it.each(CASES)("refuses a user name or password in $variable without echoing it", ({ kind, variable, optional }) => {
    for (const value of [`https://bot:${SECRET}@tracker.example.invalid/api`, `https://${SECRET}@tracker.example.invalid/api`, `http://bot:${SECRET}@127.0.0.1:8080/api`]) {
      let message = "";
      try { build(kind, variable, optional, value); } catch (error) { message = (error as Error).message; }
      expect(message).toBe(`${variable} must not carry a user name or password; supply the credential through its own variable`);
      expect(message).not.toContain(SECRET);
      expect(message).not.toContain("bot");
    }
  });

  it.each(CASES)("refuses a query string or fragment in $variable without echoing it", ({ kind, variable, optional }) => {
    for (const value of [`https://tracker.example.invalid/api?token=${SECRET}`, `https://tracker.example.invalid/api#${SECRET}`, "https://tracker.example.invalid/api?"]) {
      let message = "";
      try { build(kind, variable, optional, value); } catch (error) { message = (error as Error).message; }
      expect(message).toBe(`${variable} must not carry a query string or fragment`);
      expect(message).not.toContain(SECRET);
    }
  });

  it("reports only the scheme and host of an accepted endpoint, never its path", () => {
    vi.stubEnv("GITLAB_BASE_URL", "https://gitlab.example.invalid/api/v4");
    expect(resolveTrackerFromEnv("gitlab", env(FULL_ENV)).endpoint).toBe("https://gitlab.example.invalid");
  });

  it("reports the default endpoint when no override is set", () => {
    vi.stubEnv("GITLAB_BASE_URL", "");
    vi.stubEnv("LINEAR_API_URL", "");
    expect(resolveTrackerFromEnv("gitlab", env(FULL_ENV)).endpoint).toBe("https://gitlab.com");
    expect(resolveTrackerFromEnv("linear", env(FULL_ENV)).endpoint).toBe("https://api.linear.app");
    expect(resolveTrackerFromEnv("github", env(FULL_ENV)).endpoint).toBe("https://api.github.com");
  });
});

// GitLab #1826 criterion 3: an adapter class nothing can construct is a tracker the CLIs silently
// lack. Every exported class in src/trackers that implements Tracker or TicketWriteback must be what
// the factory builds for some TRACKER_INTAKE kind, and every kind must build one of them.
describe("every tracker adapter is reachable from a documented kind (GitLab #1826)", () => {
  const TRACKERS_DIR = dirname(fileURLToPath(import.meta.url));
  // An abstract base is not an adapter; any concrete exported class is, however it is formatted.
  const ADAPTER = /export\s+(?:default\s+)?(abstract\s+)?class\s+(\w+)[^{]*?\bimplements\b([^{]*)\{/g;

  it("the adapter classes and the kinds the factory builds are the same set", () => {
    const declared = new Set<string>();
    for (const file of readNamesSafe(TRACKERS_DIR).filter((f) => f.endsWith(".ts") && !f.endsWith(".test.ts"))) {
      for (const [, abstract, name, list] of readFileSync(join(TRACKERS_DIR, file), "utf8").matchAll(ADAPTER)) {
        if (!abstract && /\b(Tracker|TicketWriteback)\b/.test(list!)) declared.add(name!);
      }
    }
    expect(declared.size).toBeGreaterThanOrEqual(5);
    expect(TRACKER_KINDS).toEqual(Object.keys(TRACKER_INTAKE));
    const built = new Set(TRACKER_KINDS.map((kind) => resolveTrackerFromEnv(kind, env(FULL_ENV)).tracker.constructor.name));
    expect(built.size).toBe(TRACKER_KINDS.length);
    expect([...built].sort()).toEqual([...declared].sort());
  });
});
