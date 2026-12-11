# Vendored: @harvieux/verify-guard 1.0.1

Every other file in this directory is a byte-for-byte copy of the package as pnpm installed it from
the private GitLab project `harvieux-enterprises-group/ci-infrastructure`, tag `v1.0.1`, commit
`5a602193449775ba2b242f767f2679db82125def`: the files its `package.json` `files` list ships, plus
`package.json` and `README.md`. The upstream `test/` suite and `.gitlab-ci.yml` are not copied.

Why it is here (GitLab #1902): a build machine with no GitLab credential, such as the Vercel build
of `site/`, could not fetch the private git dependency, so `pnpm install` failed before any build
step. The operator ruled on 2026-12-11 to vendor it and accepted that its code becomes public with
this repository. The root `package.json` links it (`link:vendor/verify-guard`), so the install
fetches nothing for it, and `.vercelignore` uploads `vendor/`.

`README.md` and `docs/ADOPTION.md` are upstream's and still describe consuming the package as a git
dependency; for this repository, the link above replaces that. From here on, upstream and this copy
change separately: an edit to one is not carried to the other, and which one is the source of truth
is an open decision (GitLab #2818). The hashes below are of the copy as vendored.

SHA-256 of the copied files:

```
531b0f5fd5613bc646034a4b64cb9217e2ba58fa61e6382beabf2c8fdb6967a4  README.md
3dbbe47f15b25b21b23e9786063a814b867ee124af277e7b12358d2f5a390c54  docs/ADOPTION.md
7a7c2670d6533bfb8a3d77ba6b3a80f536372384cd6fedf9ce1dfd3757727544  docs/LOCK-CONTRACT.md
b2e7372b8e25a9e9aba07b92989c8df45f362589eb0bd38051f9f23902327348  package.json
28c33bff6b2c98a586855d2647915987632861ee2ba73f52d5611bd412006d24  src/guard.mjs
cef6519da7953668bc91b442f45f409980f4ec35ba2f97450d90caf2b4178778  verify-guard.mjs
```
