// TRUE NEGATIVE (N-SRI-PRESENT-TWIN, GitLab #1090): the benign twin of components/CdnScript.jsx
// for harvey-missing-sri. The same third-party CDN <script>, with a Subresource Integrity hash and
// crossOrigin set, so a tampered CDN response is refused by the browser. The rule's pattern-not
// carves out exactly a script carrying integrity (with or without crossOrigin).
export function AnalyticsSafe() {
  return (
    <script
      src="https://cdn.example.com/analytics/v3/widget.js"
      integrity="sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8wC"
      crossOrigin="anonymous"
    ></script>
  );
}
