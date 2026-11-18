import { AzureDevOpsTracker } from "./azure-devops.js";
import { GitHubTracker } from "./github.js";
import { GitLabTracker } from "./gitlab.js";
import { JiraTracker } from "./jira.js";
import { LinearTracker } from "./linear.js";
import { TRACKER_INTAKE, type TrackerKind } from "./scoped-tokens.js";
import type { TicketWriteback, Tracker } from "./types.js";

export const PUBLISH_TRACKER_KINDS = ["github", "gitlab"] as const;
export const TRACKER_KINDS = Object.keys(TRACKER_INTAKE) as TrackerKind[];

const LOOPBACK_HOSTS = new Set(["127.0.0.1", "[::1]", "localhost"]);

// GitLab #1827: an endpoint override decides where the tracker token is sent. Plain http to any
// other host puts the token on the wire in cleartext, so only https passes, plus http to a loopback
// stub (test fixtures). A user name, password, query string or fragment is refused too: each is a
// place a credential can be pasted, and the adapters append API paths to the base, so none of them
// needs one. The error names the variable and at most the scheme and host, never the full value.
export function checkTrackerEndpoint(variable: string, value: string): URL {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new Error(`${variable} is not a valid URL`);
  }
  if (url.username || url.password) throw new Error(`${variable} must not carry a user name or password; supply the credential through its own variable`);
  if (url.search || url.hash || value.includes("?") || value.includes("#")) throw new Error(`${variable} must not carry a query string or fragment`);
  if (url.protocol === "https:" || (url.protocol === "http:" && LOOPBACK_HOSTS.has(url.hostname))) return url;
  throw new Error(`${variable} must be an https URL (http is accepted only for 127.0.0.1, ::1 or localhost), not ${url.protocol}//${url.host}`);
}

interface EnvTracker {
  tracker: Tracker & TicketWriteback;
  endpoint: string; // scheme://host the token is sent to, for the CLI to print before the first request
}

const origin = (url: URL): string => `${url.protocol}//${url.host}`;

// Epic publishing, finding filing and fix-verify write-back share this env contract (GitLab #1826), so
// each tracker's variables are read in one place and the two CLIs stay in step. The caller supplies
// requireEnv, so each CLI keeps its own "omit --confirm to preview" message.
export function resolveTrackerFromEnv(kind: string, requireEnv: (name: string) => string): EnvTracker {
  switch (kind) {
    case "github": {
      const apiBaseUrl = "https://api.github.com";
      return { tracker: new GitHubTracker({ token: requireEnv("GITHUB_TOKEN"), owner: requireEnv("GITHUB_OWNER"), repo: requireEnv("GITHUB_REPO"), apiBaseUrl }), endpoint: apiBaseUrl };
    }
    case "gitlab": {
      const token = requireEnv("GITLAB_TOKEN");
      const projectId = requireEnv("GITLAB_PROJECT_ID");
      // GITLAB_BASE_URL is the self-managed API root (https://host/api/v4); unset means gitlab.com.
      const baseUrl = process.env.GITLAB_BASE_URL || "https://gitlab.com/api/v4";
      const url = checkTrackerEndpoint("GITLAB_BASE_URL", baseUrl);
      return { tracker: new GitLabTracker({ token, projectId, baseUrl }), endpoint: origin(url) };
    }
    case "jira": {
      const baseUrl = requireEnv("JIRA_BASE_URL");
      const url = checkTrackerEndpoint("JIRA_BASE_URL", baseUrl);
      return {
        tracker: new JiraTracker({ baseUrl, email: requireEnv("JIRA_EMAIL"), apiToken: requireEnv("JIRA_API_TOKEN"), projectKey: requireEnv("JIRA_PROJECT_KEY") }),
        endpoint: origin(url),
      };
    }
    case "linear": {
      const apiKey = requireEnv("LINEAR_API_KEY");
      const teamId = requireEnv("LINEAR_TEAM_ID");
      // LINEAR_API_URL is a test-fixture override (Linear has no self-hosted product); unset means api.linear.app.
      const apiUrl = process.env.LINEAR_API_URL || "https://api.linear.app/graphql";
      const url = checkTrackerEndpoint("LINEAR_API_URL", apiUrl);
      return { tracker: new LinearTracker({ apiKey, teamId, apiUrl }), endpoint: origin(url) };
    }
    case "azure": {
      const orgUrl = requireEnv("AZURE_ORG_URL");
      const url = checkTrackerEndpoint("AZURE_ORG_URL", orgUrl);
      return { tracker: new AzureDevOpsTracker({ orgUrl, project: requireEnv("AZURE_PROJECT"), pat: requireEnv("AZURE_PAT") }), endpoint: origin(url) };
    }
    default:
      throw new Error(`unknown tracker "${kind}" (expected ${TRACKER_KINDS.join("|")})`);
  }
}

// epic.ts publishes through this; it checks --tracker against PUBLISH_TRACKER_KINDS first.
export function trackerFromEnv(kind: string, requireEnv: (name: string) => string): Tracker & TicketWriteback {
  return resolveTrackerFromEnv(kind, requireEnv).tracker;
}
