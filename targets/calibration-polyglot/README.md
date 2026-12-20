# calibration-polyglot

Python and Go duplication (M4) calibration fixtures (GitLab#3179). The duplication engine, jscpd, compares every format it
supports, so a Python or Go copy is an M4 finding like a TypeScript one. The answer key is the `M4-P-CLONE-PY`,
`M4-P-CLONE-GO`, `M4-N-PY-*` and `M4-N-GO-*` rows of `src/scan/calibration/m4-m5.entries.ts`, scored by the live M4
calibration test in `src/quality-scan.test.ts` (with `targets/calibration/dup`), and described in
`targets/calibration/GROUND-TRUTH.md`, "Batch M4+M5".

They live beside `targets/calibration` rather than in it because that target is measured with nine Python, Go, Rust, C#,
C and C++ files already. MEASURED 2026-12-19: these nine files moved it to 18, past the count bound of 10 that M1-LANG-00
and the M6 source-coverage rows use, so the calibration target's M1 and M6 rows read partial in the dry-run family. The
dry-run does not run M4, so nothing of M4 is lost by measuring the files here.
