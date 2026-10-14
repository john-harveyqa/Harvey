import { GitHubTracker } from "./github.js";
import { GitLabTracker } from "./gitlab.js";

export const PUBLISH_TRACKER_KINDS = ["github", "gitlab"] as const;

// Epic publishing, finding filing and fix-verify write-back share this env contract so a GitLab engagement is not a
// second code path. GITLAB_BASE_URL is the self-managed API root (https://host/api/v4); unset means gitlab.com.
export function trackerFromEnv(kind: string, requireEnv: (name: string) => string): GitHubTracker | GitLabTracker {
  switch (kind) {
    case "github":
      return new GitHubTracker({ token: requireEnv("GITHUB_TOKEN"), owner: requireEnv("GITHUB_OWNER"), repo: requireEnv("GITHUB_REPO") });
    case "gitlab": {
      const baseUrl = process.env.GITLAB_BASE_URL;
      return new GitLabTracker({ token: requireEnv("GITLAB_TOKEN"), projectId: requireEnv("GITLAB_PROJECT_ID"), ...(baseUrl ? { baseUrl } : {}) });
    }
    default:
      throw new Error(`unknown tracker "${kind}" (expected ${PUBLISH_TRACKER_KINDS.join("|")})`);
  }
}
