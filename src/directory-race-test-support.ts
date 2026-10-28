// A production enumeration bound is only proven when a test can show what happens WITHOUT it, and
// the sites that matter are revalidations that run after a directory was already admitted: the only
// way into them with a wide listing is a writer racing the observer (#1441). This simulates that
// writer deterministically. It watches directory listings (one `Dir` handle per listing), and just
// before the Nth listing of `dir` is first read it creates `extra` files there, so that listing sees
// a population larger than the one admitted. It also counts the entries each listing pulled, which
// is what separates "stopped at the bound" from "read everything, then noticed".
// REASON: src/directory-race-test-support.ts's exports have no production caller and are listed by the test-only-exports gate, because they are Vitest spies on `Dir.prototype.readSync` that exist only to let tests race a writer against a directory listing (#1441); their callers are *.test.ts files, which knip.production.json deliberately does not treat as production. Same shape as src/suite-scope.ts and src/vitest-event-loop-probe.ts.
// KIND: empirical
// PROVENANCE: MEASURED 2026-10-28 — `pnpm test-only-exports` reports `file   src/directory-race-test-support.ts — every export unreachable: countListings, DirectoryRace, raceOnListing` and exits 1 (GATE FAIL — 1 new, 0 stale) before this reason and its baseline row. A production caller would defeat the purpose: the module imports `vi` from vitest.
// FALSIFIER: test -f knip.production.json || exit 127; test -f src/directory-race-test-support.ts || exit 127; o=$(pnpm test-only-exports --list 2>&1); case "$o" in *"test-only-exports gate (#1307)"*) ;; *) exit 127;; esac; case "$o" in *"src/directory-race-test-support.ts — every export unreachable"*) exit 1;; *) exit 0;; esac
// TOUCHES: src/directory-race-test-support.ts knip.production.json

import { Dir, writeFileSync } from "node:fs";
import { join } from "node:path";
import { vi } from "vitest";

/** Entries pulled per listing of every directory whose path satisfies `match`, in listing order. */
export function countListings(match: (path: string) => boolean): number[] {
  const original = Dir.prototype.readSync;
  const listings: number[] = [];
  const sessions = new WeakMap<Dir, number>();
  vi.spyOn(Dir.prototype, "readSync").mockImplementation(function (this: Dir) {
    if (match(this.path)) {
      if (!sessions.has(this)) { sessions.set(this, listings.length); listings.push(0); }
      listings[sessions.get(this)!]!++;
    }
    return original.call(this);
  });
  return listings;
}

interface DirectoryRace {
  /** Entries pulled (readSync calls, including the end-of-stream read) per listing of `dir`, in order. */
  readonly listings: number[];
  readonly injected: () => boolean;
}

export function raceOnListing(dir: string, nth: number, extra: number): DirectoryRace {
  const original = Dir.prototype.readSync;
  const listings: number[] = [];
  const sessions = new WeakMap<Dir, number>();
  let injected = false;
  vi.spyOn(Dir.prototype, "readSync").mockImplementation(function (this: Dir) {
    if (this.path === dir) {
      if (!sessions.has(this)) {
        sessions.set(this, listings.length);
        listings.push(0);
        if (listings.length === nth && !injected) {
          injected = true;
          for (let i = 0; i < extra; i++) writeFileSync(join(dir, `raced-${i}`), "");
        }
      }
      listings[sessions.get(this)!]!++;
    }
    return original.call(this);
  });
  return { listings, injected: () => injected };
}
