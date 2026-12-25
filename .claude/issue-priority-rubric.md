# Harvey issue priority rubric, version 2 (operator decision 2026-12-05)

Harvey is an external code-audit service: eleven audit modules M1-M11 of EQUAL weight. The client deliverable is a findings file and a rendered report. Priority measures harm, not module.

## P1 — only these five classes (1-4 in a path a real engagement runs on current main)
1. **Client-visible leak**: a client secret or credential, or an operator machine path, name or token, printed or stored in the client deliverable or in output an operator hands on, where it should be hidden.
2. **Sandbox or environment exposure**: client code runs outside the client-code sandbox, inherits operator credentials or environment, or can write outside its run folder; client data or the client's checkout is modified or lost.
3. **Audit crashes, hangs, exports nothing, or silently skips**: on a plausible target a module or the whole audit stops, never finishes, or leaves a module, target, folder or file unassessed with no disclosure reaching the deliverable; a not-assessed case is shown as assessed.
4. **A gate that cannot fail**: main or a required check is broken or blind (reports pass without running, never runs, or can be bypassed by the change it gates); the fix tier can close or mis-state a client ticket wrongly.

5. **How we develop** (operator rulings 2026-12-05: "things that affect how we work should be highest priority", then "I mean more how we develop not how we use the tool"): a defect or gap in the way Harvey itself gets built, which costs every later change — the sweep and its ledger, agent profiles and briefs, review, acceptance and merge gates, issue filing and triage, CI throughput and reliability (queues, flaky or load-sensitive checks, runners), local verification tooling, session handoff and memory. NOT in this class: how an operator uses Harvey on an engagement (running an audit, CLI ergonomics, engagement runbooks, operator-facing output) — those are rated by classes 1-4 or as P2/P3. A one-off chore that touches tooling but changes nothing about how later changes go is not in this class either.

A detector miss or false clear is P1 ONLY when it is a false clean on a COMMON shape (ordinary idiomatic code a typical client has, not a contrived construction) AND measured on current main. Every other individual detector miss, false positive, wrong severity or wording gap is P2.

## P2
A real defect or gap with limited reach, a rare trigger or a workaround; individual detector misses and false positives; wrong severity; unclear or incomplete disclosure wording; a missing regression test for a P1-class behaviour; a flaky or load-sensitive test that fails only locally or has failed the hosted pipeline once (one that has failed the hosted pull-request checks or main's `ci` workflow repeatedly on unrelated changes is P1 class 5); operator-facing wrong output.

## P3
Chores, cleanup, refactors, docs, enhancements, speed-ups with no failing case, hardening with no known trigger, venture and product ideas.

When torn, choose the lower urgency and say why. A P1 names its class (1-5 or "common false clean") and the concrete harm in one line.

## At filing
Every issue gets exactly one priority label and one model-tier label when it is created, with the harm line in the body. A P1 rating made by a cheap triage pass is a candidate until a second pass has checked it against current main and for duplicates.
