// Ambient types for sample-page-counts.mjs, same pattern as sample-note-labels.d.mts.
interface SampleCounts { findingsShown: number; kindsInRun: number; companionCandidates?: number }
export declare function companionPhrase(count: number): string;
export declare function sampleShownSentence(source: SampleCounts): string;
export declare function sampleHeadline(source: SampleCounts): string;
