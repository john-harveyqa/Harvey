import SampleReportClient from "./SampleReportClient";

export const metadata = {
  title: "Sample report — what a Harvey audit looks like",
  description:
    "A sample Harvey audit report in the paid report's layout: its verdict, findings ranked by blast radius across all ten modules, each with evidence and a named fix, and the coverage ledger showing what ran and what didn't. Synthetic demonstration data.",
  alternates: { canonical: "/sample-report" },
  openGraph: {
    title: "Sample report — what a Harvey audit looks like",
    description: "The paid report's layout: its verdict, ranked findings with named fixes, and the coverage ledger. Synthetic demo data.",
    url: "https://harvey-qa.com/sample-report",
    type: "article",
  },
};

export default function SampleReport() {
  return <SampleReportClient />;
}
