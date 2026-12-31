# Infrastructure: code in the repository is in scope, live infrastructure is not probed — and what is not assessed is disclosed

Decision record for #886. Written so this is not re-litigated as a coverage gap every time the
module list is reviewed.

## The decision

Operator ruling 2026-12-17 (GitLab #3102), replacing the ruling recorded here on 2026-07-23 for #886:
a client's **live** infrastructure (the hosts, clusters and cloud accounts) is not probed by a Harvey
audit, and infrastructure code committed to the audited repository is in scope. Docker Compose files
are checked today (`src/scan/compose-config.ts`, see "What is checked" below). Dockerfiles,
Terraform/OpenTofu files, Kubernetes manifests and Helm charts are found, counted and named as not
assessed in `INFRA-SCOPE-00` until their checks land (GitLab #3103).

<!--
REASON: only the client's live infrastructure is outside a Harvey audit; infrastructure code committed to the audited repository is in scope and is read kind by kind (Compose under GitLab #3102, the other kinds under GitLab #3103)
KIND: decisional
PROVENANCE: MEASURED 2026-12-17 (the operator ruling recorded on GitLab #3102; it replaces the #886 ruling recorded here on 2026-07-23)
OWNER: operator
DECISION: docs/design/infrastructure-out-of-scope.md (GitLab #3102); revisit condition in "What would change this" below
-->


## What this decision does NOT cover: GitHub Actions workflows are IN scope

Recorded here so the boundary is not re-litigated at the next module-list review (#1212).

`.github/workflows/*.yml` is **not** infrastructure code for the purposes of this decision, and the
files above are not a list Actions belongs on. Harvey analyses workflows today:

- Four classes arrive inherited from the registry `p/security-audit` pack the mechanical scan
  already runs (`yaml.github-actions.security.*`): mutable action tag, `pull_request_target` with a
  checkout of the PR head, shell injection through a `run:` interpolation, and `curl | sh`. MEASURED
  2026-07-27 against a deliberately hostile workflow — the run recorded in #1212 and in
  `src/scan/gha-permissions.ts`'s header, which is also where the count comes from. Do not quote it
  from here; `pnpm detector-census` is the current answer.
- Harvey's own `GITHUB_TOKEN`-scope pass (`src/scan/gha-permissions.ts`, #1212/#1245) covers what
  that measurement showed missing: `permissions: write-all` at workflow level, the same at job
  level, and the absence check for a workflow that declares no `permissions:` block at all and so
  inherits the repository default.
- Everything above lands in `CI_PIPELINE_CATEGORY` ("CI/CD pipeline hygiene"), which M11 delivers
  (GitLab #3499). `src/quick-scan.ts` reports it but does **not** grade it (#996) — a `curl | sh` in CI is a real finding
  but not app-surface exploitability.
- `src/scan/infra-scope.ts` does not classify workflow YAML as infrastructure (its Kubernetes test
  requires both `apiVersion:` and `kind:`), so nothing here is double-counted as not-assessed.

The reason the line falls here rather than at "any YAML that isn't application code": a workflow is
part of the **software supply chain of the repository under audit**, not of the customer's deployed
infrastructure. A `pull_request_target` job that checks out attacker-controlled code with a
write-scoped token compromises the repo — including the tenant-isolation code that is Harvey's whole
thesis. Terraform describing a VPC does not. That is also why the commodity argument below does not
transfer: the ASPM tools own the IaC ruleset market, but the classes here ride along with a scanner
Harvey already runs, at no build cost, and are reported in their own non-grading category.

So a repo with `.github/workflows/` gets findings, not an `INFRA-SCOPE-00` not-assessed row. A gap
in this area is an ordinary detection gap to be filed and closed, not a scope question to be
reopened.

## What is checked: Docker Compose

Compose files (`compose.yaml`, `docker-compose.yml` and their override and variant names) outside
build and vendored directories are read as written and checked for container and orchestration
misconfiguration: privileged containers, added dangerous Linux capabilities, disabled confinement,
shared host namespaces, a mounted container-engine socket, sensitive host paths, data-store or admin
ports published on every interface, root users, credentials set inline in `environment`, and images
on a mutable tag. The findings are M1's, reported in their own category, `Container orchestration
(Compose)`, which `src/quick-scan.ts` reports but does not grade: a Compose file is as often a
developer's local stack as a production deployment. What the file alone does not decide (a value
written with a variable, a user set by an image or Dockerfile this check does not read) is counted in
`COMPOSE-SCOPE-00`, a method note. An `include` or `extends` target that was not read is classed by
cause (GitLab #3175): outside the audited folder is `COMPOSE-OUTSIDE-00` (optional scope, listed as
not assessed in this run); inside it, a target that could not be read or followed is
`COMPOSE-UNREAD-00`, and so is any target whose location is not known: a path written with a variable,
an entry that is not plain text, or a path with a colon that is not a remote form Compose loads (an
`oci://`, `git` or `ssh` URL, an `http(s)` URL ending in `.git`, or `user@host:`) and names no file in
the project (a step that did not run, so M1 reads partial when it otherwise ran). A colon-named path
that does name a file in the project is read like any other.
`COMPOSE-SCOPE-00` keeps the method-limit facts only.
A Compose file that does not parse, or that a bound on the check's work refused, is named in
`COMPOSE-PARSE-00`, and M1 then reads partial. Nothing in a Compose file is fetched or executed, and
`env_file` targets are not read.

## Why this was out of scope until 2026-12-17

From #886 until the 2026-12-17 ruling, IaC and container scanning was left out as consolidated ASPM
territory (Trivy, Checkov, Aikido, Cycode, Checkmarx One, OX), on the reasoning that building it
would trade Harvey's differentiator — a **proven** multi-tenant isolation boundary, demonstrated
dynamically against a live two-tenant stack — for parity in a market we would enter last. The
ruling keeps that line for live infrastructure, which Harvey does not probe, and moves it for
infrastructure code in the audited repository, which is in scope.

The same reasoning governs the sibling decision on multi-language SAST (#871): where a second
language matters to Harvey's thesis it is because *DB-access code in it bypasses the tenant
boundary*, not because generic SAST coverage is missing.

## What we DO owe the client

The coverage guard is absolute on this point (`MODULES.md`, "The principle that runs through all
eleven"): *"an unstated limitation reads as a clean bill of health"*. A repo with a `terraform/`
directory whose report never mentions it is telling the client, by omission, that it was looked at
and found fine.

So the mechanical scan finds infrastructure files and emits one `INFRA-SCOPE-00` row (Info / N-A,
`src/scan/infra-scope.ts`) naming each kind found, its file count and an example path. The row fires
only when such files exist — a repo without them gets nothing. It takes one of three forms:

- Every file found is Compose: the files are named as checked, the row states that live
  infrastructure is not probed, and it is a method note.
- Compose and other kinds: Compose is named as checked; the other kinds are named as found and NOT
  assessed, with a pointer to a dedicated scanner; the row states that live infrastructure is not
  probed; and M1 lists those kinds as not assessed in this run.
- No Compose: every kind found is named as NOT assessed, with the same pointer and the same effect on
  M1. This form still tells the client the risk class is excluded by design and does not mention live
  infrastructure; rewording it for the 2026-12-17 ruling is part of GitLab #3103.

The kinds named as not assessed are Dockerfiles (`Dockerfile`, `Dockerfile.*`, `*.dockerfile`),
Terraform/OpenTofu (`*.tf`, `*.tfvars`), Helm charts (`Chart.yaml` or `Chart.yml`) and Kubernetes
manifests (a YAML file of at most 512 KiB with a line starting `apiVersion:` and a line starting
`kind:`).

## What would change this

A client engagement where the tenant boundary itself is enforced in infrastructure — for example,
per-tenant network policies or per-tenant database credentials issued by Terraform — is inside
Harvey's thesis rather than outside it. The infrastructure code that sets such a boundary is in
scope under the 2026-12-17 ruling, like any other infrastructure code in the repository; the live
infrastructure it configures is still not probed.
