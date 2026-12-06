# Harvey issue priority rubric, version 2 (operator decision 2026-12-05, GitLab #2592)

Every agent that files an issue, or asks the supervisor to, reads this first. Priority measures harm, not module: M1-M10 have equal weight.

## At filing

Every issue gets exactly one priority label (`P1`, `P2` or `P3`) and one model-tier label (`haiku`, `sonnet`, `opus`, `fable`) when it is created, and the body states the harm in one line. A P1 names its class (1-5 or "common false clean") and the concrete harm. When torn, choose the lower urgency and say why.

A P1 on a product defect (classes 1-4, common false clean) is a CANDIDATE: a filing agent's single pass is not enough. The second check happens before the label stays: the supervisor, at sweep start, re-reads each open P1 against current main and for duplicates (`tools/harvey-tsx src/cli/priority-census.ts` lists them), and the acceptance verifier re-checks the P1 on any follow-up an MR declares. Class 5 (how we develop) is rated by the filer, and the supervisor still checks it for duplicates.

## P1: only these five classes (1-4 in a path a real engagement runs on current main)

1. **Client-visible leak**: a client secret or credential, or an operator machine path, name or token, printed or stored in the client deliverable or in output an operator hands on, where it should be hidden.
2. **Sandbox or environment exposure**: client code runs outside the client-code sandbox, inherits operator credentials or environment, or can write outside its run folder; client data or the client's checkout is modified or lost.
3. **Audit crashes, hangs, exports nothing, or silently skips**: on a plausible target a module or the whole audit stops, never finishes, or leaves a module, target, folder or file unassessed with no disclosure reaching the deliverable; a not-assessed case is shown as assessed.
4. **A gate that cannot fail**: main or a required check is broken or blind (reports pass without running, never runs, or can be bypassed by the change it gates); the fix tier can close or mis-state a client ticket wrongly.
5. **How we develop**: a defect or gap in the way Harvey itself gets built, which costs every later change: the sweep and its ledger, agent profiles and briefs, review, acceptance and merge gates, issue filing and triage, CI throughput and reliability (queues, flaky or load-sensitive checks, runners), local verification tooling, session handoff and memory. NOT in this class: how an operator uses Harvey on an engagement (running an audit, CLI ergonomics, engagement runbooks, operator-facing output); those are rated by classes 1-4 or as P2/P3. A one-off chore that touches tooling but changes nothing about how later changes go is not in this class either.

A detector miss or false clear is P1 ONLY when it is a false clean on a COMMON shape (ordinary idiomatic code a typical client has, not a contrived construction) AND measured on current main. Every other individual detector miss, false positive, wrong severity or wording gap is P2.

## P2

A real defect or gap with limited reach, a rare trigger or a workaround; individual detector misses and false positives; wrong severity; unclear or incomplete disclosure wording; a missing regression test for a P1-class behaviour; a flaky test that blocks merges; operator-facing wrong output.

## P3

Chores, cleanup, refactors, docs, enhancements, speed-ups with no failing case, hardening with no known trigger, venture and product ideas.
