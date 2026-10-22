// GitLab #1373 — the path-identity half of the coverage-disclosure family (M1-LANG-00, M1-SFC-00,
// INFRA-SCOPE-00). MechanicalScanContext admits only paths the target-relative identity contract
// accepts (src/scan/target-path-identity.ts). A file whose name the contract refuses (a control
// character, a drive-letter prefix) is never read by an in-process detector, so it is named here as
// not assessed rather than vanishing. Before #1373 one such file made examined-unit validation
// refuse the whole mechanical scan, discarding every finding from the files that were assessable.
//
// REASON: the target-path identity contract refuses identities with control characters or a drive-letter prefix, so admission declines those files and this row names them
// KIND: empirical
// PROVENANCE: MEASURED 2026-10-21: quick-scan on a target holding `src/a\b.ts` exited 1 with "examined-unit identity 2 is not a canonical target-relative path"; the backslash shape is now admitted, and the refused shapes are the ones targetPathIdentityProblem names
// FALSIFIER: test -f src/scan/target-path-identity.ts || exit 127; grep -q 'contains a control character' src/scan/target-path-identity.ts && exit 1 || exit 0
// TOUCHES: src/scan/target-path-identity.ts, src/scan/mechanical-context.ts

import type { Finding } from "../findings.js";
import { encodedTargetPath, targetPathIdentityProblem } from "./target-path-identity.js";

const SHOWN = 10;

export function checkUnadmittedTargetPaths(paths: readonly string[]): Finding[] {
  if (paths.length === 0) return [];
  const listed = [...paths].sort().slice(0, SHOWN)
    .map((path) => `${encodedTargetPath(path)} (${targetPathIdentityProblem(path) ?? "refused"})`)
    .join("; ");
  const more = paths.length > SHOWN ? `; and ${paths.length - SHOWN} more` : "";
  return [{
    id: "M1-PATH-00",
    title: `${paths.length} file${paths.length === 1 ? "" : "s"} with a path outside the target-relative identity contract not assessed`,
    severity: "Info",
    confidence: "N/A",
    category: "Coverage",
    taxonomy: "Coverage — file path outside the target-relative identity contract not assessed",
    location: "(repo-wide)",
    status: "Open",
    evidence: `Harvey's mechanical scan admits a file only when its target-relative path is a canonical POSIX identity: "/" separates segments and every other byte, a backslash included, is a literal filename character. These files were present but declined at admission, shown percent-encoded with the reason: ${listed}${more}.`,
    impact: "No in-process M1-M10 detector read these files and no examined-unit count includes them, so an absence of findings in them is not assessed, not clean. External binaries that walk the scan directory themselves (Gitleaks, Semgrep) may still have read them. Every other file in the target was scanned and its findings are delivered.",
    fix: "Rename the files to printable names without a leading drive letter (for example `git mv`), then rerun the audit; or review them by hand for the same classes the mechanical scan checks.",
    value: 1,
    ease: 4,
    safety: 5,
    mechanical: true,
  }];
}
