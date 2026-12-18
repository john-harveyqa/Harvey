// How the public sample says how many findings it lists, for the sample page (site/app/sample-report) and the report's method sentence
// (src/sample-report.ts). One finding per kind is the rule; a built-asset candidate the run's companion holds is listed beyond it because the
// Built client assets section says each candidate appears once among the findings (GitLab#3100). Both numbers come from the page data
// (`findingsShown` one per kind, `companionCandidates` the further ones, absent when there are none), so the page and the PDF cannot say two things.

/** The phrase for the candidates listed beyond one per kind. */
export const companionPhrase = (count) => `${count} further built-client-asset candidate${count === 1 ? "" : "s"}`;

/** "The N below are one finding of each kind", with the further candidates named when there are any. */
export const sampleShownSentence = (source) =>
  `The ${source.findingsShown} below are one finding of each kind${source.companionCandidates ? `, and ${companionPhrase(source.companionCandidates)}` : ""}`;

/** The heading over the findings: "N findings, one of each of the run's K kinds", with the further candidates named when there are any. */
export const sampleHeadline = (source) =>
  `${source.findingsShown} findings, one of each of the run's ${source.kindsInRun} kinds${source.companionCandidates ? `, and ${companionPhrase(source.companionCandidates)}` : ""}`;
