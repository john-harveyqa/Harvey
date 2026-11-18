// Scoped-token auth intake (#747, least-privilege). The filing CLI reads a tracker credential from
// the environment. This module documents, per tracker, the MINIMUM scope that credential needs —
// so an engagement provisions an issues-create-only token, never a broad repo/admin PAT. It is
// intake documentation + the env-var contract, not a scope verifier: a tracker won't tell us a
// token's granted scopes without spending the token, so we document the least-privilege setup and
// keep the credential itself confined to the Authorization header (never a flag, log, or error —
// see http.ts and credentials.test.ts).

export type TrackerKind = "github" | "gitlab" | "jira" | "linear" | "azure";

interface TrackerIntake {
  // The env vars the CLI reads for this tracker. NAMES only — values never appear here or in logs.
  envVars: string[];
  // The least-privilege grant to request when minting the token.
  minimumScope: string;
  // How to provision it, one line, for the per-engagement intake.
  setup: string;
}

export const TRACKER_INTAKE: Record<TrackerKind, TrackerIntake> = {
  github: {
    envVars: ["GITHUB_TOKEN", "GITHUB_OWNER", "GITHUB_REPO"],
    minimumScope: "fine-grained PAT with Issues: Read and write on the target repo only (classic: public_repo, or repo for a private repo — no admin/workflow)",
    setup: "Create a fine-grained PAT scoped to the single client repo, Issues → Read and write; nothing else.",
  },
  gitlab: {
    envVars: ["GITLAB_TOKEN", "GITLAB_PROJECT_ID", "GITLAB_BASE_URL"],
    minimumScope: "token with the api scope (GitLab has no narrower issue-write scope) whose identity is a Reporter on the one client project and a member of nothing else",
    setup: "Prefer a project access token on the single client project (scope api, role Reporter); if the plan does not offer one, use a dedicated bot user's personal token with the same scope and only that project membership. Never a group token or an operator's own token. Set GITLAB_BASE_URL (https://<host>/api/v4) only for self-managed GitLab.",
  },
  jira: {
    envVars: ["JIRA_BASE_URL", "JIRA_EMAIL", "JIRA_API_TOKEN", "JIRA_PROJECT_KEY"],
    minimumScope: "API token for a user whose project role holds, on the target project only: Browse Projects (marker search and reading comments), Create Issues, Add Comments and Transition Issues (fix-verify write-back), and Edit Issues (every filing run: labels are written with PUT after create)",
    setup: "Mint an Atlassian API token for a service user granted Browse Projects, Create Issues, Add Comments, Transition Issues and Edit Issues on the one audit project; Edit Issues is required for every filing run because labels are written with PUT after the issue is created.",
  },
  linear: {
    envVars: ["LINEAR_API_KEY", "LINEAR_TEAM_ID", "LINEAR_API_URL"],
    minimumScope: "personal API key (Linear has no narrower scope than the creating member's access) from a dedicated service member of the one client team, with Write permission only (create and update issues, comments and labels)",
    setup: "Invite a dedicated service member to the single client team only, mint a personal API key under it (Settings -> Security & access -> Personal API keys), and set LINEAR_TEAM_ID to that team's id. LINEAR_API_URL is optional (default https://api.linear.app/graphql) and is a test-fixture override only, since Linear has no self-hosted product; leave it unset for a client engagement.",
  },
  azure: {
    envVars: ["AZURE_ORG_URL", "AZURE_PROJECT", "AZURE_PAT"],
    minimumScope: "PAT with Work Items: Read & Write, scoped to the target project (no code/build/release scopes)",
    setup: "Create a project-scoped PAT with only Work Items → Read & Write.",
  },
};

// One-tracker intake sheet for the CLI's --auth-intake. References env-var NAMES; never reads or
// echoes a token value.
export function intakeDoc(kind: TrackerKind): string {
  const it = TRACKER_INTAKE[kind];
  return [
    `Auth intake — ${kind} (least-privilege)`,
    `  Minimum scope: ${it.minimumScope}`,
    `  Provision:     ${it.setup}`,
    `  Env vars:      ${it.envVars.join(", ")}`,
    `  The token is read from the environment only — never passed as a flag, logged, or serialized.`,
  ].join("\n");
}
