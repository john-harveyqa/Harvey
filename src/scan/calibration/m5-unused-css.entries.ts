import type { CorpusEntry } from "./types.js";

// M5 unused-CSS answer key (#1184). Every row here is `review` tier: a statically unreferenced
// selector is a maintainability defect the client triages, never a graded security row. The rows
// are exercised exactly, fixture by fixture, in src/detectors/m5-unused-css.test.ts; the
// validate-calibration census counts them, its M1 matrix does not score them (module-tagged).
// Match keys name the selector the finding quotes, never a path segment (#1355 self-match rule).

const M5 = "M5";
const ROOT = "m5-unused-css";

export const m5UnusedCssEntries: CorpusEntry[] = [
  { module: M5, id: "M5-CSS-P-DEAD-CLASS", kind: "positive", cls: "Class selector no source, markup or stylesheet references", location: `${ROOT}/styles/app.css`, match: ["dead-banner"], expectedTier: "review", expectedSeverity: "Low", note: ".dead-banner is defined once and its name (or camelCase deadBanner) appears in no searched file, while the sibling .used-card (including its @media variant) is referenced by widget.tsx and stays silent." },
  { module: M5, id: "M5-CSS-P-DEAD-ID", kind: "positive", cls: "Id selector no source or markup references", location: `${ROOT}/styles/app.css`, match: ["dead-anchor"], expectedTier: "review", expectedSeverity: "Low", note: "#dead-anchor has no id=, href=#, or getElementById reference anywhere in the searched population." },
  { module: M5, id: "M5-CSS-P-MODULE-DEAD", kind: "positive", cls: "CSS Module local class never read from the styles object", location: `${ROOT}/styles/dead.module.css`, match: ["module-dead"], expectedTier: "review", expectedSeverity: "Low", note: "dead.module.css is imported by nothing; neither module-dead nor moduleDead appears in any source, so the module-aware search (own name plus camelCase form) still finds no reference." },
  { module: M5, id: "M5-CSS-N-MODULE-REFERENCED", kind: "negative", cls: "CSS Module classes referenced via camelCase and bracket forms", location: `${ROOT}/styles/panel.module.css`, note: ".title-bar is read as styles.titleBar and .row-gap as styles[\"row-gap\"] in widget.tsx; both reference forms must count, so neither selector is reported." },
  { module: M5, id: "M5-CSS-N-DYNAMIC-PREFIX", kind: "negative", cls: "Selector covered by a recorded dynamic class prefix", location: `${ROOT}/styles/dynamic.css`, note: "widget.tsx builds `btn-${variant}`; the recorded prefix btn- covers .btn-primary, which is counted as dynamic-suppressed in M5-UNUSED-CSS-SCOPE-00 rather than reported." },
  { module: M5, id: "M5-CSS-N-ESCAPED", kind: "negative", cls: "Escaped utility-style selector that cannot be token-matched", location: `${ROOT}/styles/escaped.css`, note: ".sm\\:flex carries a backslash escape; the model cannot token-match it against source text, so it is counted as an escaped selector in the scope row and never reported." },
  { module: M5, id: "M5-CSS-N-VENDOR", kind: "negative", cls: "Vendored third-party stylesheet excluded by path", location: `${ROOT}/vendor/normalize.css`, note: "A vendor/ directory is outside the admitted population; its unreferenced .vendor-only is counted as an excluded sheet in the scope row, not reported." },
  { module: M5, id: "M5-CSS-N-PREPROCESSOR", kind: "negative", cls: "Preprocessor source counted but not parsed", location: `${ROOT}/styles/theme.scss`, note: "SCSS is not parsed by the plain-CSS pass; theme.scss is counted as a preprocessor stylesheet in the scope row and .scss-dead makes no defect claim." },
];
