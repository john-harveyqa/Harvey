# Azure DevOps tracker smoke runbook

Operator procedure for proving the Azure DevOps adapter (`src/trackers/azure-devops.ts`, Work Items REST API 7.1) against a real organisation before a paid engagement files work items there. Refs #23 (acceptance bullet 2). Everything below was read from the code at the time of writing; re-read the files named if they have changed.

Use a scratch project, not the client's. Every write below creates or edits real work items.

## 1. Credentials

Run `tools/harvey-tsx src/cli/file-findings.ts --auth-intake azure` for the current least-privilege wording. It names three environment variables: `AZURE_ORG_URL` (`https://dev.azure.com/<org>`), `AZURE_PROJECT` and `AZURE_PAT`. The PAT needs only Work Items: Read & Write, scoped to the one project; that one scope covers every call the adapter makes (WIQL query, create, PATCH including `System.State` and `System.History`, comment read, attachment upload). A PAT can only narrow what its owner may do, so the owning identity must also be allowed to view and edit work items in the scratch project (ASSUMED from the Azure DevOps permission model, not measured; a 401 or 403 in section 4 is the signal). It is sent as HTTP Basic with an empty username, read from the environment only, and scrubbed from error text by `src/trackers/http.ts`.

## 2. Offline checks (no token, no network)

`src/trackers/azure-devops.test.ts` is a light-suite file. Its test evidence is the hosted `verify` job of the GitHub `ci` workflow (`CLAUDE.md`, "Verification"), and a push run of `main` runs the whole light suite; run it here as well (`pnpm test:file src/trackers/azure-devops.test.ts`) only where a local run adds value. Find that run for the commit you smoke from and read its `verify` job, then run the dry run here (a Harvey CLI, not a test):

```bash
gh run list -R john-harveyqa/Harvey --workflow ci.yml --event push --commit "$(git rev-parse HEAD)" --json databaseId,conclusion,headSha
gh run view <run id> -R john-harveyqa/Harvey --json jobs --jq '.jobs[] | select(.name == "verify") | .conclusion'
tools/harvey-tsx src/cli/file-findings.ts dry-run/findings-report.json --target targets/calibration --tracker azure --connected
```

Expected: the `verify` job's conclusion is `success` (it prints nothing while the run is in progress; an empty run list means that commit has no push run on GitHub's `main`: smoke from a commit that has one), and the last command prints a `[dry-run]` plan and exits 0 without touching the network. Without `--connected` nothing is filed.

## 3. Process-template facts to confirm first

- Work item types default to `Epic` and `User Story` (Agile process). Other process templates name these differently (check the project). The CLIs do not expose `epicWorkItemType`/`storyWorkItemType`, so a non-Agile project needs a code change before the smoke can pass.
- `transitionState` writes `System.State` of `Closed` to close and `New` to reopen. Those names are Agile-specific (other process templates name their done state differently, for example `Done`; check the project) and are configurable only in code (`closedStateName`, `reopenedStateName`). A wrong name fails the PATCH and the CLI exits 1.
- Story points use `Microsoft.VSTS.Scheduling.StoryPoints`; the CLIs never call `setEstimate`.
- Labels are written to `System.Tags`, joined with `; `.
- Descriptions are written as given (markdown text into `System.Description`, an HTML field), so markdown renders as literal text.

## 4. Live smoke: file

```bash
export AZURE_ORG_URL=... AZURE_PROJECT=... AZURE_PAT=...
tools/harvey-tsx src/cli/file-findings.ts dry-run/findings-report.json --target targets/calibration --tracker azure --connected --engagement ado-smoke --confirm --out <scratch>/tickets.json
```

JIRA_BASE_URL / AZURE_ORG_URL must be an https URL; plain http is refused except for 127.0.0.1, ::1 or localhost, and a URL carrying a user name, password, query string or fragment is refused (the credential goes in its own variable). With --confirm the CLI first prints Filing to <scheme://host>; confirm that it is the intended tracker.

The file holds the calibration target's full findings set, so the live run files every paid-tier row: the section 2 plan shows the count (MEASURED 2026-10-21: 160 findings in 10 epics; re-run to get today's). That is why this runs against a scratch project only.

Pass criteria:
- exit 0, and the summary line reports epics created and findings filed;
- `<scratch>/tickets.json` lists each work item with its web URL from `_links.html.href`;
- in Azure DevOps, each story has a Parent link to its category epic, tags include `harvey` and `harvey:severity:*`, and the description ends with a `<!-- harvey-finding:... -->` marker.

## 5. Idempotency (marker recovery)

Re-run the exact command. Expected: nothing new is created; findings are reported as already present and epics `reused`. `findByMarker` runs a WIQL `CONTAINS` query on `System.Description`, then fetches each hit to verify project and marker. WIQL text search is indexed asynchronously, so an immediate re-run can miss the index and create duplicates. If it does, record the delay and clean up by hand. Add `--update` to patch rather than skip.

## 6. Live smoke: fix-verify write-back

`fix-verify` looks each ticket up by its marker, so it must be given the SAME findings file and the SAME `--engagement` label that section 4 used; a different file or label finds no tickets and the write-back is a disclosed no-op (`no ticket found for its marker`).

Offline first (no token, no network; the write-back prints as a `[dry-run]` plan):

```bash
tools/harvey-tsx src/cli/fix-verify.ts dry-run/findings-report.json --target targets/calibration --tracker azure --engagement ado-smoke --out <scratch>/fix-verify.json
```

This re-runs the detector for every finding in the file, one Semgrep process per Semgrep-backed finding, so it is slow: MEASURED 2026-10-21, it had not finished after 70 minutes on a host at load 20 to 70 (killed, no exit code), so do not rely on it finishing quickly. The next block narrows the file to one finding, which finishes in about 16 seconds (MEASURED, same host). On the unmodified in-repo `targets/calibration` the Semgrep rows report `unverifiable` (measured on the two Semgrep rows `SEM-128` and `SEM-204`: Semgrep reports `did not scan ... ignored by .gitignore/.semgrepignore, or an unrecognised extension` from inside this worktree), and the plan named only `M6-SOURCE-COVERAGE-*` rows when the supervisor's verifier ran it (second-hand, not re-run to completion here); those are Info rows, which section 4 does not file (the paid-tier threshold holds Info and Review-confidence rows back), so the write-back reports `no ticket found for its marker` and a live run against this checkout transitions nothing.

To see a real close, verify a fixed COPY of the target from outside the repository, with the file narrowed to the one finding you fixed. The narrowed file keeps `meta` and the finding unchanged, so its marker is identical to the one section 4 stamped (checked offline: the marker in `fix-verify`'s report equals what `findingMarker` returns for the same finding and `--engagement` label). Fix the finding in the copy first; this removes `"none"` from the JWT allowlist, which is the planted `harvey-jwt-none-alg` bug (finding `SEM-204`, Critical, filed in section 4):

```bash
git archive --prefix=fixed/ HEAD:targets/calibration | tar -x -C <scratch>
node -e 'const fs=require("fs");const d=JSON.parse(fs.readFileSync("dry-run/findings-report.json","utf8"));fs.writeFileSync(process.argv[1],JSON.stringify({meta:d.meta,findings:d.findings.filter(f=>f.id==="SEM-204")}))' <scratch>/sem-204.json
sed -i.bak 's/\["RS256", "none"\]/["RS256"]/' <scratch>/fixed/lib/jwt.js
tools/harvey-tsx src/cli/fix-verify.ts <scratch>/sem-204.json --target <scratch>/fixed --tracker azure --engagement ado-smoke --out <scratch>/fix-verify.json
```

Expected offline (MEASURED 2026-10-21 with the narrowed file: exit 0, 16 seconds): a plan row `close  ticket of SEM-204 — detector no longer fires — verified resolved`. Then add `--paid --confirm` with the section 4 environment to apply it. (`--paid` only matters once `--prior` makes the run an additional rescan.)

Pass criteria: a verification entry appears on the `SEM-204` work item (a `System.History` write in the Discussion, de-duplicated by its `harvey-writeback` marker on retry; `System.Description` is untouched) and the work item moves to its configured closed state. The state names are the process-template names from section 3; a wrong name fails the PATCH and the CLI exits 1. The reverse path (a regressed finding reopening its ticket) needs a second run with `--prior <scratch>/fix-verify.json` after reintroducing the bug, and is not covered by the steps above.

## 7. Attachment smoke (no CLI path)

`attachBrief` uploads the bytes, then adds an `AttachedFile` relation; `completeAttachment` is idempotent and resumes from the upload receipt. It is reachable only through `src/epic-builder/publish.ts`, and `src/cli/epic.ts` accepts only `github` and `gitlab` (`PUBLISH_TRACKER_KINDS` in `src/trackers/from-env.ts`). The mocked-HTTP tests cover it; there is no live smoke path until epic publishing gains an Azure kind. Do not claim it was smoke-tested.

## 8. Cleanup

Delete the scratch work items and revoke the PAT. Record the date, the organisation, the observed pass or fail per section, and any index delay in the engagement log.
