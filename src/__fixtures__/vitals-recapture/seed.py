#!/usr/bin/env python3
"""
Seed a throwaway git repo + `.vitals` provenance DB whose REAL
`vitals 0.2.0 report --json` output reproduces every planted M3 calibration entry,
then capture that output to `src/__fixtures__/vitals-report.json` (issue #1146, row 6 of #1130).

WHY this exists: the fixture doubles as the M3 calibration-corpus plant
(`src/scan/calibration/m3.entries.ts`, scored via `buildCoverageMatrix` in
`src/hotspot-scan.test.ts`). A faithful capture cannot be a single ad-hoc run pasted in — the plant
encodes specific hotspot / truck-factor / coupling / AI-provenance RELATIONSHIPS. This script builds
a repo whose git history + provenance DB make vitals emit those relationships, so every number in the
fixture comes from the tool, not from a keyboard. See the sibling PROVENANCE.md.

Records may be TRIMMED/DROPPED from the capture but never hand-EDITED. This script edits INPUTS
(repo history), never the tool's OUTPUT.

Usage:
    python3 src/__fixtures__/vitals-recapture/seed.py [--out <path>] [--keep-repo]

Requires vitals 0.2.0 installed at the pinned plugin path (EXPECTED_VITALS_VERSION in
src/cli/hotspot-scan.ts). Verified 2026-07-26: `vitals_cli.py version` -> `Vitals v0.2.0`.
"""

import argparse
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
DEFAULT_OUT = os.path.join(REPO_ROOT, "src", "__fixtures__", "vitals-report.json")
_PLUGIN_CLI = os.path.expanduser(
    "~/.claude/plugins/cache/vitals/vitals/0.2.0/scripts/vitals_cli.py"
)
# The pinned plugin path when present (local plugin install); else vitals_cli.py on PATH — how CI
# installs it (conservation.yml adds the cloned vitals scripts dir to PATH). run_vitals asserts the
# version either way, so a wrong version on PATH still fails loud.
VITALS_CLI = _PLUGIN_CLI if os.path.exists(_PLUGIN_CLI) else (shutil.which("vitals_cli.py") or _PLUGIN_CLI)
EXPECTED_VERSION = "Vitals v0.2.0"

DAY = 86400
NOW = int(time.time())

ALICE = ("alice", "alice@example.com")
BOB = ("bob", "bob@example.com")
CAROL = ("carol", "carol@example.com")


# --- File-content generators -------------------------------------------------
# vitals' complexity score (complexity.py) for non-Python files is driven by INDENTATION nesting
# depth and file length; branch keywords are NOT counted for non-.py files. So "high complexity"
# means deep, long nesting. Bodies below are chosen to land each file in the intended health bucket;
# the exact score is READ BACK from the tool, never asserted here.

def deep_body(fn_name, levels, inner_lines):
    """A deeply-nested, optionally-long function — drives a LOW health score (high complexity)."""
    kw = ["if (a) {", "for (const x of xs) {", "while (a) {", "if (b) {", "if (c) {", "if (d) {", "if (e) {"]
    out = [f"export function {fn_name}(a, b, c, d, e, xs) {{", "  let acc = 0;"]
    for i in range(levels):
        out.append("  " * (i + 1) + kw[i % len(kw)])
    for j in range(inner_lines):
        out.append("  " * (levels + 1) + f"acc += x{j % 7} + {j};")
    for i in range(levels, 0, -1):
        out.append("  " * i + "}")
    out.append("  return acc;")
    out.append("}")
    return "\n".join(out)


def mid_body(fn_name, levels):
    """A moderately-nested short function — mid health; still gated in (nesting >= 3)."""
    out = [f"export function {fn_name}(a, b, xs) {{", "  let acc = 0;"]
    for i in range(levels):
        out.append("  " * (i + 1) + ("for (const x of xs) {" if i == 1 else "if (a) {"))
    out.append("  " * (levels + 1) + "acc += 1;")
    for i in range(levels, 0, -1):
        out.append("  " * i + "}")
    out.append("  return acc;")
    out.append("}")
    return "\n".join(out)


def low_body(fn_name):
    """Nesting depth EXACTLY 3 with lots of flat filler — the smallest complexity score a file can
    carry while still clearing vitals' nesting>2 gate (so it appears in the hotspot table but scores
    HEALTHY). This is the M3-N-CHURN-TRIVIAL / M3-N-AIPROV-HUMAN file: highest raw churn, lowest risk."""
    out = [f"export function {fn_name}(a, b, xs) {{", "  let acc = 0;"]
    # flat filler dilutes the deep-nesting ratio so the score sits in the HEALTHY band
    for i in range(14):
        out.append(f"  const c{i} = {i};")
    out += ["  if (a) {", "    for (const x of xs) {", "      acc += 1;", "    }", "  }",
            "  return acc;", "}"]
    return "\n".join(out)


# file -> (body, churn_count, author_pool). Each churn commit is authored by pool[i % len(pool)] and
# lands on its OWN calendar day (except the a<>b joint commits). Multi-author files rotate 3 authors
# so no single author holds >50% of a file's commits -> truck_factor >= 2. billing is sole-authored
# -> truck_factor 1. There is NO shared initial commit: a single-author creation commit would tip
# every file toward that author and collapse truck_factor to 1 (observed). Files are created on first
# touch inside their own churn loop.
TRIO = [ALICE, BOB, CAROL]
FILES = {
    "core/checkout.ts":       (deep_body("checkout", 6, 210),  17, TRIO),   # high churn + high complexity -> #1 hotspot
    "generated/schema.gen.ts":(low_body("schema"),             18, TRIO),   # highest RAW churn, lowest risk -> NOT top-K
    "core/billing.ts":        (deep_body("billing", 6, 120),   14, [ALICE]),# sole author -> truck_factor 1
    "core/reporting.ts":      (deep_body("reporting", 6, 200), 16, TRIO),   # multi-author (must NOT be truck_factor 1)
    "core/a.ts":              (mid_body("a", 4),                0,  []),     # churned only WITH core/b.ts (coupling)
    "core/b.ts":              (mid_body("b", 4),                0,  []),
    "lib/stable.ts":          (mid_body("stable", 3),           2,  TRIO),   # LOW churn; AI-authored but not high-churn
}
AB_CHURN = 5  # core/a.ts <> core/b.ts always co-committed -> exactly one coupling edge


def git(repo, *args, author=None, when=None):
    env = dict(os.environ)
    if author:
        name, email = author
        env["GIT_AUTHOR_NAME"] = env["GIT_COMMITTER_NAME"] = name
        env["GIT_AUTHOR_EMAIL"] = env["GIT_COMMITTER_EMAIL"] = email
    if when is not None:
        env["GIT_AUTHOR_DATE"] = env["GIT_COMMITTER_DATE"] = f"@{when} +0000"
    # Output is CAPTURED, not discarded (#1206). This used to be stderr=DEVNULL, and when a
    # `commit` here started failing intermittently in CI the job log carried only a Python
    # traceback and `returned non-zero exit status 1` — git's own message, the one piece of
    # evidence that would name the cause, had been thrown away. 85 runs across macOS and
    # ubuntu:24.04 (loaded and unloaded, 2026-07-27) did not reproduce it, so the next CI
    # occurrence is the only remaining source of evidence and it has to arrive readable.
    # `git status` is dumped alongside because exit 1 is git's code for "nothing to commit",
    # which would mean the preceding `add` staged nothing — that is the hypothesis to confirm
    # or kill, not a conclusion.
    r = subprocess.run(["git", "-C", repo, *args], env=env,
                       capture_output=True, text=True)
    if r.returncode != 0:
        status = subprocess.run(["git", "-C", repo, "status", "--porcelain"],
                                capture_output=True, text=True)
        sys.exit(
            f"git {' '.join(args)} failed (exit {r.returncode}) in {repo}\n"
            f"--- git stdout ---\n{r.stdout}"
            f"--- git stderr ---\n{r.stderr}"
            f"--- git status --porcelain ---\n{status.stdout}{status.stderr}"
        )


def write_file(repo, path, body, rev):
    full = os.path.join(repo, path)
    os.makedirs(os.path.dirname(full), exist_ok=True)
    # The REV line is top-level (indent 0), so bumping it changes NOTHING about nesting depth or
    # length — complexity stays constant across churn commits, only the churn COUNT grows.
    with open(full, "w") as f:
        f.write(body + f"\nexport const REV = {rev};\n")


def build_repo(repo):
    git(repo, "init", "-q", "-b", "main")
    git(repo, "config", "user.name", "seed")
    git(repo, "config", "user.email", "seed@example.com")
    # #1703: git >= 2.54 detaches `git maintenance run --auto` after EVERY commit, and for a corpus
    # this shape one of those background processes runs `git repack -d -l --cruft --write-midx`,
    # which DELETES the loose objects it just packed while the seed's next `git add`/`git commit` —
    # and, later, vitals' own `git log` — are still reading them. MEASURED 2026-07-31 in ubuntu
    # containers: git 2.43.0 -> 0 detaches, 0 packs, 293 loose objects; git 2.54.0 (the runner image's
    # git that day) -> ONE DETACH PER COMMIT (72 here, = the corpus's commit count, which is the
    # durable way to say it; #1705 recorded 73), 1 background repack, 0 loose, 1 pack. That race is
    # the source of BOTH conservation failure signatures. Measured by unlinking core/billing.ts's loose blob in a
    # built corpus and replaying the four commands the seed and vitals actually run: `git commit`
    # printed the CI log's line verbatim, down to the sha —
    #   error: invalid object 100644 4d193a8444f26e2c021839ca7397511831407130 for 'core/billing.ts'
    #   error: Error building trees
    # — and `git log --numstat` (vitals' get_file_churn) exited 128, which its own `_run_git` swallows
    # into an empty churn table, emptying code_files and so `hotspots`. The three commands that were
    # still POPULATED in run 30635897491 all exited 0 on the same broken corpus: `log --name-only`
    # (coupling), `log --format=%aN -- <file>` (knowledge_risk) and the seed's own `log --oneline`
    # sanity line — none of them reads blob CONTENT. What the A/B establishes is that the PRECONDITION
    # is deterministic and version-gated: every 2.54 build repacks this corpus and unlinks all 293
    # loose objects, every 2.43 build leaves all 293 loose. What is INFERRED is only the read-vs-unlink
    # timing window — 560 seed builds and ~55k `git log --numstat` samples on git 2.54.0 did not catch
    # the race arising on its own. This is not a retry either way: it removes a
    # concurrent mutation of the fixture's input that the fixture was never measuring.
    # assert_no_background_gc() below fails loud if a future git finds another route to it.
    git(repo, "config", "gc.auto", "0")
    git(repo, "config", "maintenance.auto", "false")

    # Distinct calendar days for every churn commit so no two unrelated files ever share a day (which
    # would manufacture a spurious coupling pair). Days 3..~74 ago -> all inside the 90-day churn
    # window. Files are created on first touch — no shared initial commit (see the FILES note).
    day = 3
    rev = 1

    for path, (body, churn, authors) in FILES.items():
        for i in range(churn):
            write_file(repo, path, body, rev)
            git(repo, "add", path)
            git(repo, "commit", "-q", "-m", f"churn {path} {i}", author=authors[i % len(authors)],
                when=NOW - day * DAY)
            day += 1
            rev += 1

    # core/a.ts <> core/b.ts: always committed TOGETHER, each on its own day -> one coupling edge.
    for i in range(AB_CHURN):
        write_file(repo, "core/a.ts", FILES["core/a.ts"][0], rev)
        write_file(repo, "core/b.ts", FILES["core/b.ts"][0], rev)
        git(repo, "add", "core/a.ts", "core/b.ts")
        git(repo, "commit", "-q", "-m", f"churn a+b {i}", author=TRIO[i % len(TRIO)],
            when=NOW - day * DAY)
        day += 1
        rev += 1


def assert_no_background_gc(repo):
    """Fail loud if anything packed or pruned the corpus while it was being built.

    The gc.auto/maintenance.auto config in build_repo is a claim about git's behaviour, and git is an
    upstream tool that moves — 2.54 started detaching per-commit maintenance where 2.43 did not, and
    nothing in this repo would have noticed. So the claim is CHECKED rather than trusted: with auto
    maintenance off, every object this seed writes stays loose for the life of the throwaway repo, so
    a pack (or a repack's in-flight .tmp-*-pack) means a background process mutated the corpus and the
    #1703 race is live again. Cheap, and it converts the next occurrence from an intermittent red into
    a named one.

    Called AFTER run_vitals, not after build_repo: the offending maintenance process is DETACHED, so
    it can land any time up to and including the vitals run itself. Measured 2026-07-31 on git 2.54.0
    — the pack appeared only after build_repo's last commit had returned, so a check placed there
    would have passed while the race was live."""
    packdir = os.path.join(repo, ".git", "objects", "pack")
    stray = sorted(os.listdir(packdir)) if os.path.isdir(packdir) else []
    if stray:
        sys.exit(
            f"background gc ran against the seed corpus in {repo}: .git/objects/pack contains {stray}.\n"
            "build_repo sets gc.auto=0 and maintenance.auto=false precisely so nothing repacks or prunes\n"
            "the corpus mid-build (#1703). A pack here means this git found another route to auto\n"
            "maintenance — re-read `git config --list --show-origin` in this repo and disable it too,\n"
            "rather than letting a background `repack -d` unlink loose objects the next command reads."
        )


def seed_provenance(repo):
    """Seed `.vitals/store.db` so provenance.has_data is true with a specific ai_files list:
    core/checkout.ts (AI-authored + high churn -> M3-P-AIPROV) and lib/stable.ts (AI-authored but
    LOW churn -> M3-N-AIPROV-STABLE). generated/schema.gen.ts is deliberately ABSENT (high churn but
    human -> M3-N-AIPROV-HUMAN). Matches db.py's schema exactly (get_ai_file_stats groups Edit/Write
    over a 30-day window, ordered by total_events DESC)."""
    vdir = os.path.join(repo, ".vitals")
    os.makedirs(vdir, exist_ok=True)
    db_path = os.path.join(vdir, "store.db")
    conn = sqlite3.connect(db_path)
    conn.executescript(
        """
        CREATE TABLE provenance_events (
            event_id TEXT PRIMARY KEY, session_id TEXT NOT NULL, timestamp REAL NOT NULL,
            file_path TEXT NOT NULL, tool_name TEXT NOT NULL, lines_changed INTEGER DEFAULT 0,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP);
        CREATE TABLE schema_meta (key TEXT PRIMARY KEY, value TEXT);
        INSERT INTO schema_meta (key, value) VALUES ('version', '2');
        """
    )
    # (file, edits, writes) -> checkout 34 events, stable 12 events, all within the 30-day window.
    # Three distinct sessions so provenance.summary.total_sessions == 3.
    plan = [("core/checkout.ts", 30, 4), ("lib/stable.ts", 10, 2)]
    sessions = [str(uuid.uuid4()) for _ in range(3)]
    for file_path, edits, writes in plan:
        n = 0
        for kind, count in (("Edit", edits), ("Write", writes)):
            for _ in range(count):
                # spread across the last 25 days (inside the 30-day get_ai_file_stats window)
                ts = NOW - (1 + (n % 25)) * DAY
                conn.execute(
                    "INSERT INTO provenance_events (event_id, session_id, timestamp, file_path, tool_name) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (str(uuid.uuid4()), sessions[n % 3], ts, file_path, kind),
                )
                n += 1
    conn.commit()
    conn.close()


def git_scope_sanity(repo):
    """Independent, error-visible check that the seeded repo's 90-day churn window has commits --
    the precondition vitals' OWN `git log --since=90.days.ago` queries need to produce non-empty
    hotspots/coupling/knowledge_risk. vitals 0.2.0's git_analysis._run_git discards stderr AND
    collapses ANY non-zero exit or timeout to an empty result, indistinguishable in its JSON output
    from "no history in window" (read from the plugin source at
    ~/.claude/plugins/cache/vitals/vitals/0.2.0/scripts/git_analysis.py, not assumed). This capture
    answers, from OUTSIDE that swallow point, whether the window genuinely had no commits (a real
    seed bug) or git itself failed (the #1206 flake class) -- something vitals' own output cannot
    say. Recorded in the fixture as `_gitScopeSanity`, read by
    src/scan/fixture-drift-contracts.ts's classifyVitalsGitScopeFailure.

    scopeMatchesToplevel separates the two causes that produce the IDENTICAL all-empty signature.
    main()'s realpath() exists to prevent the second one: vitals resolves the repo root via
    `git rev-parse --show-toplevel` (symlinks resolved) while scoping against the path it was
    handed, so a handed path that is not already the resolved toplevel empties the file scope with
    git working perfectly. The comparison is deliberately LITERAL -- realpath()ing both sides would
    make it always true and measure nothing, because the mismatch under test IS resolved-vs-handed.
    Without this field the NOT-RUN gate would absorb a regression in that realpath() as a disclosed
    flake (raised by PR #1398's acceptance verifier).
    """
    r = subprocess.run(
        ["git", "-C", repo, "log", "--since=90.days.ago", "--oneline"],
        capture_output=True, text=True,
    )
    commits = len(r.stdout.strip().splitlines()) if r.returncode == 0 and r.stdout.strip() else 0
    top = subprocess.run(
        ["git", "-C", repo, "rev-parse", "--show-toplevel"],
        capture_output=True, text=True,
    )
    toplevel = top.stdout.strip() if top.returncode == 0 else None
    return {
        "commits": commits,
        "returncode": r.returncode,
        "stderr": (r.stderr.strip() or None),
        "scopeMatchesToplevel": toplevel == repo,
    }


def run_vitals(repo):
    ver = subprocess.run([sys.executable, VITALS_CLI, "version"], capture_output=True, text=True)
    if ver.stdout.strip() != EXPECTED_VERSION:
        sys.exit(f"vitals version mismatch: expected {EXPECTED_VERSION!r}, got {ver.stdout.strip()!r}")
    out = subprocess.run([sys.executable, VITALS_CLI, "report", "--json", repo],
                         capture_output=True, text=True, cwd=repo)
    if out.returncode != 0:
        sys.exit(f"vitals report failed:\n{out.stderr}")
    return json.loads(out.stdout)


NOTE = (
    "CAPTURED, not hand-written. Real `vitals 0.2.0 report --json` output, produced by "
    "src/__fixtures__/vitals-recapture/seed.py against a purpose-seeded throwaway git repo + "
    ".vitals provenance DB (see src/__fixtures__/vitals-recapture/PROVENANCE.md). "
    "The seed reproduces every planted M3 calibration entry (m3.entries.ts) from the tool's own "
    "output: core/checkout.ts is the #1 churn x complexity hotspot (M3-P-HOTSPOT / M3-P-AIPROV); "
    "generated/schema.gen.ts has the highest RAW churn but ranks outside top-3 by risk "
    "(M3-N-CHURN-TRIVIAL / M3-N-AIPROV-HUMAN); core/billing.ts is sole-authored -> truck_factor 1 "
    "(M3-P-TRUCK1); core/reporting.ts is multi-author (M3-N-MULTIAUTHOR); core/a.ts<>core/b.ts are "
    "always co-committed -> one coupling edge (M3-P-COUPLING); lib/stable.ts is AI-authored but LOW "
    "churn (M3-N-AIPROV-STABLE). Records may be dropped from this capture, never edited. "
    "To re-capture: python3 src/__fixtures__/vitals-recapture/seed.py"
)


# GitLab #3447: the two analyses with a previous snapshot. vitals compares against the newest snapshot
# saved before today, so the first run's snapshot is moved back in time (an input, like the history).
TREND_BASELINE_DAYS = 14
TREND_NOTES = {
    "degrading": "the second analysis follows one commit that replaces core/a.ts with a much more deeply nested, longer body",
    "steady": "the second analysis follows further commits to core/reporting.ts and core/billing.ts that leave their code "
              "as it was; each file's health slips, by less than the 0.5 vitals counts as degrading",
}


def add_snapshot_tables(repo):
    """The provenance DB seeded above has no snapshot tables, and vitals skips saving a snapshot without
    them. vitals' own init_db creates them, as it does in a repository where the plugin is installed."""
    sys.path.insert(0, os.path.dirname(VITALS_CLI))
    import db  # vitals' own module
    db.init_db(os.path.join(repo, ".vitals", "store.db"))


def backdate_snapshots(repo):
    conn = sqlite3.connect(os.path.join(repo, ".vitals", "store.db"))
    moved = conn.execute("UPDATE health_snapshots SET timestamp = timestamp - ?", (TREND_BASELINE_DAYS * DAY,)).rowcount
    conn.commit()
    conn.close()
    if moved != 1:
        sys.exit(f"expected the first analysis to save exactly one snapshot, found {moved}")


def further_history(repo, trend):
    """What happens to the repo between the two analyses, as (file, body, authors) commits."""
    if trend == "degrading":
        commits = [("core/a.ts", deep_body("a", 6, 200), TRIO)]
    else:
        # Enough commits to move each file across one of vitals' churn steps (15 and 25 changes).
        commits = [("core/reporting.ts", FILES["core/reporting.ts"][0], TRIO)] * 10
        commits += [("core/billing.ts", FILES["core/billing.ts"][0], [ALICE])] * 2
    for i, (path, body, authors) in enumerate(commits):
        write_file(repo, path, body, 10_000 + i)
        git(repo, "add", path)
        git(repo, "commit", "-q", "-m", f"later {path} {i}", author=authors[i % len(authors)], when=NOW - DAY + i)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=DEFAULT_OUT)
    ap.add_argument("--keep-repo", action="store_true")
    ap.add_argument("--trend", choices=sorted(TREND_NOTES),
                    help="capture a second analysis of the same repo, compared with the first")
    args = ap.parse_args()

    # realpath: on macOS $TMPDIR is a /var -> /private/var symlink, and vitals derives the repo root
    # via `git rev-parse --show-toplevel` (which resolves symlinks) while scoping against the path it
    # was handed — a mismatch empties the file scope. Hand it the resolved path from the start.
    repo = os.path.realpath(tempfile.mkdtemp(prefix="vitals-seed-"))
    try:
        build_repo(repo)
        seed_provenance(repo)
        sanity = git_scope_sanity(repo)
        if args.trend:
            add_snapshot_tables(repo)
        report = run_vitals(repo)
        if args.trend:
            backdate_snapshots(repo)
            further_history(repo, args.trend)
            report = run_vitals(repo)
        assert_no_background_gc(repo)

        # Prepend a provenance _note (metadata, not a tool field) — mirrors the lighthouse fixtures.
        # Absolute capture-machine path leaks nothing useful; normalize `scope`/path-ish fields.
        # _gitScopeSanity is likewise metadata (#1206), not a vitals field.
        note = NOTE
        if args.trend:
            note = (
                "CAPTURED, not hand-written. Real `vitals 0.2.0 report --json` output of a SECOND analysis of the "
                "repo seed.py builds: " + TREND_NOTES[args.trend] + ". The first analysis's saved snapshot is moved "
                f"{TREND_BASELINE_DAYS} days back between the two. To re-capture: python3 "
                f"src/__fixtures__/vitals-recapture/seed.py --trend {args.trend} --out "
                f"src/__fixtures__/vitals-report-trend-{args.trend}.json"
            )
        out = {"_note": note, "_gitScopeSanity": sanity}
        out.update(report)
        with open(args.out, "w") as f:
            json.dump(out, f, indent=2)
            f.write("\n")

        # Inspection summary to stderr — never trusted as the source of truth, just for tuning.
        ranked = sorted(report["hotspots"], key=lambda h: -h["risk_score"])
        print("=== hotspot ranking (risk desc) ===", file=sys.stderr)
        for h in ranked:
            print(f"  {h['risk_score']:7.1f}  churn={h['changes']:2d} {h['churn_label']:4s} "
                  f"comp={h['complexity_score']:3d} health={h['health']}  {h['file_path']}", file=sys.stderr)
        print("=== knowledge_risk ===", file=sys.stderr)
        for k in report["knowledge_risk"]:
            print(f"  tf={k['truck_factor']} authors={k['author_count']}  {k['file_path']}", file=sys.stderr)
        print("=== coupling ===", file=sys.stderr)
        for c in report["coupling"]:
            print(f"  {c['file_a']} <> {c['file_b']}  co={c['co_changes']} strength={c['coupling_strength']}", file=sys.stderr)
        print("=== provenance.ai_files ===", file=sys.stderr)
        for a in (report.get("provenance", {}) or {}).get("ai_files", []):
            print(f"  {a['file_path']}  total_events={a['total_events']} edit={a['edit_count']} write={a['write_count']}", file=sys.stderr)
        print("=== git scope sanity (independent of vitals, #1206) ===", file=sys.stderr)
        print(f"  commits(90d window)={sanity['commits']} returncode={sanity['returncode']}"
              f" scopeMatchesToplevel={sanity['scopeMatchesToplevel']}"
              + (f" stderr={sanity['stderr']!r}" if sanity["stderr"] else ""), file=sys.stderr)
        print(f"\nwrote {args.out}", file=sys.stderr)
    finally:
        if args.keep_repo:
            print(f"kept repo at {repo}", file=sys.stderr)
        else:
            shutil.rmtree(repo, ignore_errors=True)


if __name__ == "__main__":
    main()
