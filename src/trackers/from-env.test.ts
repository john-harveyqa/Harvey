import { afterEach, describe, expect, it, vi } from "vitest";
import { GitHubTracker } from "./github.js";
import { GitLabTracker } from "./gitlab.js";
import { trackerFromEnv } from "./from-env.js";

const env = (values: Record<string, string>) => (name: string): string => {
  const value = values[name];
  if (!value) throw new Error(`${name} is required`);
  return value;
};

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
    expect(() => trackerFromEnv("bitbucket", env({}))).toThrow(/expected github\|gitlab/);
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
