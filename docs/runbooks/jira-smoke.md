# Jira Cloud tracker smoke runbook

Operator procedure for proving the Jira adapter (`src/trackers/jira.ts`, REST API v3) against a real Jira Cloud project before a paid engagement files tickets there. Refs #23 (acceptance bullet 2). Everything below was read from the code at the time of writing; re-read the files named if they have changed.

Use a scratch project, not the client's. Every write below creates or edits real issues.

## 1. Credentials

Run `tools/harvey-tsx src/cli/file-findings.ts --auth-intake jira` for the current least-privilege wording. It names four environment variables: `JIRA_BASE_URL` (`https://<site>.atlassian.net`), `JIRA_EMAIL`, `JIRA_API_TOKEN` and `JIRA_PROJECT_KEY`. The adapter sends HTTP Basic with the email and API token. The token is read from the environment only, never a flag, and the shared HTTP helper (`src/trackers/http.ts`) scrubs it from error text. Use a service user whose project role holds exactly these permissions on the one scratch project: Browse Projects (the JQL marker search in section 5 and reading comments), Create Issues (section 4), Add Comments and Transition Issues (section 6), and Edit Issues (required for every filing run in sections 4 and 5, not only `--update`: labels are written with `PUT /rest/api/3/issue/{key}` after create, because the create call never sends them). The mapping from each REST call in `src/trackers/jira.ts` to a permission name is ASSUMED from Atlassian's permission names, not measured; the falsifier is a smoke run by a user holding only this set, which exits 0 on every section. A 403 names the missing permission.

## 2. Offline checks (no token, no network)

`src/trackers/jira.test.ts` is a light-suite file. Its test evidence is the hosted `verify` job of the GitHub `ci` workflow (`CLAUDE.md`, "Verification"), and a push run of `main` runs the whole light suite; run it here as well (`pnpm test:file src/trackers/jira.test.ts`) only where a local run adds value. Find that run for the commit you smoke from and read its `verify` job, then run the dry run here (a Harvey CLI, not a test):

```bash
gh run list -R john-harveyqa/Harvey --workflow ci.yml --event push --commit "$(git rev-parse HEAD)" --json databaseId,conclusion,headSha
gh run view <run id> -R john-harveyqa/Harvey --json jobs --jq '.jobs[] | select(.name == "verify") | .conclusion'
tools/harvey-tsx src/cli/file-findings.ts dry-run/findings-report.json --target targets/calibration --tracker jira --connected
```

Expected: the `verify` job's conclusion is `success` (it prints nothing while the run is in progress; an empty run list means that commit has no push run on GitHub's `main`: smoke from a commit that has one), and the last command prints a `[dry-run]` plan of epics and items and exits 0 without touching the network. Without `--connected` the run is free-tier and files nothing.

## 3. Instance facts to confirm first

- Issue type names default to `Epic` and `Story`. A project using other names needs them set in `JiraConfig` (`epicIssueType`, `storyIssueType`); the CLIs do not expose these, so a renamed process needs a code change before the smoke can pass.
- Story points use `customfield_10016` by default (`setEstimate`). Confirm the field id on the instance. The CLIs never call `setEstimate`.
- Stories link to their epic through the `parent` field, which requires a team-managed or recent company-managed project that supports it.
- Descriptions are converted to ADF by splitting on blank lines into plain paragraphs. Markdown headings and lists render as literal text; that is expected, not a defect.

## 4. Live smoke: file

```bash
export JIRA_BASE_URL=... JIRA_EMAIL=... JIRA_API_TOKEN=... JIRA_PROJECT_KEY=SMOKE
tools/harvey-tsx src/cli/file-findings.ts dry-run/findings-report.json --target targets/calibration --tracker jira --connected --engagement jira-smoke --confirm --out <scratch>/tickets.json
```

JIRA_BASE_URL / AZURE_ORG_URL must be an https URL; plain http is refused except for 127.0.0.1, ::1 or localhost, and a URL carrying a user name, password, query string or fragment is refused (the credential goes in its own variable). With --confirm the CLI first prints Filing to <scheme://host>; confirm that it is the intended tracker.

The file holds the calibration target's full findings set, so the live run files every paid-tier row: the section 2 plan shows the count (MEASURED 2026-10-21: 160 findings in 10 epics; re-run to get today's). That is why this runs against a scratch project only.

Pass criteria:
- exit 0, and the summary line reports epics created and findings filed;
- `<scratch>/tickets.json` lists each ticket with a `ref.url` under `/browse/<KEY>`;
- in Jira, each story's parent is its category epic, labels include `harvey` and `harvey:severity:*`, and the description ends with a `<!-- harvey-finding:... -->` marker.

## 5. Idempotency (marker recovery)

Re-run the exact command. Expected: nothing new is created; the summary reports findings as already present and epics `reused`. `findByMarker` uses a JQL `text ~` search and then checks project and marker locally. Jira indexes text asynchronously, so a re-run within seconds of the first can miss the index and create duplicates. If that happens, record the delay observed and clean up the duplicates by hand; it is a property of the instance, not a failure of the adapter. Add `--update` to patch the tickets rather than skip them.

## 6. Live smoke: fix-verify write-back

`fix-verify` looks each ticket up by its marker, so it must be given the SAME findings file and the SAME `--engagement` label that section 4 used; a different file or label finds no tickets and the write-back is a disclosed no-op (`no ticket found for its marker`).

Offline first (no token, no network; the write-back prints as a `[dry-run]` plan):

```bash
tools/harvey-tsx src/cli/fix-verify.ts dry-run/findings-report.json --target targets/calibration --tracker jira --engagement jira-smoke --out <scratch>/fix-verify.json
```

This re-runs the detector for every finding in the file, one Semgrep process per Semgrep-backed finding, so it is slow: MEASURED 2026-10-21, it had not finished after 70 minutes on a host at load 20 to 70 (killed, no exit code), so do not rely on it finishing quickly. The next block narrows the file to one finding, which finishes in about 16 seconds (MEASURED, same host). On the unmodified in-repo `targets/calibration` the Semgrep rows report `unverifiable` (measured on the two Semgrep rows `SEM-128` and `SEM-204`: Semgrep reports `did not scan ... ignored by .gitignore/.semgrepignore, or an unrecognised extension` from inside this worktree), and the plan named only `M6-SOURCE-COVERAGE-*` rows when the supervisor's verifier ran it (second-hand, not re-run to completion here); those are Info rows, which section 4 does not file (the paid-tier threshold holds Info and Review-confidence rows back), so the write-back reports `no ticket found for its marker` and a live run against this checkout transitions nothing.

To see a real close, verify a fixed COPY of the target from outside the repository, with the file narrowed to the one finding you fixed. The narrowed file keeps `meta` and the finding unchanged, so its marker is identical to the one section 4 stamped (checked offline: the marker in `fix-verify`'s report equals what `findingMarker` returns for the same finding and `--engagement` label). Fix the finding in the copy first; this removes `"none"` from the JWT allowlist, which is the planted `harvey-jwt-none-alg` bug (finding `SEM-204`, Critical, filed in section 4):

```bash
git archive --prefix=fixed/ HEAD:targets/calibration | tar -x -C <scratch>
node -e 'const fs=require("fs");const d=JSON.parse(fs.readFileSync("dry-run/findings-report.json","utf8"));fs.writeFileSync(process.argv[1],JSON.stringify({meta:d.meta,findings:d.findings.filter(f=>f.id==="SEM-204")}))' <scratch>/sem-204.json
sed -i.bak 's/\["RS256", "none"\]/["RS256"]/' <scratch>/fixed/lib/jwt.js
tools/harvey-tsx src/cli/fix-verify.ts <scratch>/sem-204.json --target <scratch>/fixed --tracker jira --engagement jira-smoke --out <scratch>/fix-verify.json
```

Expected offline (MEASURED 2026-10-21 with the narrowed file: exit 0, 16 seconds): a plan row `close  ticket of SEM-204 — detector no longer fires — verified resolved`. Then add `--paid --confirm` with the section 4 environment to apply it. (`--paid` only matters once `--prior` makes the run an additional rescan.)

Pass criteria: a verification comment appears on the `SEM-204` ticket (ADF, de-duplicated by its `harvey-writeback` marker on retry) and the issue moves to a done-category status. Jira workflows are per project, so the adapter picks the first available transition by status category. If none exists it throws and the CLI exits 1; that is the intended loud failure. The reverse path (a regressed finding reopening its ticket) needs a second run with `--prior <scratch>/fix-verify.json` after reintroducing the bug, and is not covered by the steps above.

## 7. Not reachable from a CLI

`attachBrief` (native multipart upload with `X-Atlassian-Token: no-check`), `setEstimate` and `createStory` linked from the epic builder are only reachable through `src/epic-builder/publish.ts`, and `src/cli/epic.ts` accepts only `github` and `gitlab` (`PUBLISH_TRACKER_KINDS` in `src/trackers/from-env.ts`). The mocked-HTTP tests cover them; there is no live smoke path for them until epic publishing gains a Jira kind. Do not claim they were smoke-tested.

## 8. Cleanup

Delete the scratch issues and revoke the API token. Record the date, the Jira site, the observed pass or fail per section, and any index delay in the engagement log.
