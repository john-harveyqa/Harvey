// PLANTED BUG (P-OWASP-REACT-JSON-STATE-REPLACE-PASSTHROUGH, GitLab #1513): a `.replace` after
// JSON.stringify that looks like the escape remedy but escapes the wrong character. `</script>` in
// the data survives, so this must be reported; only an escape of `<` itself clears the call.

import { db } from "../db/client";

export default async function ProductJsonLdWrongEscape({ params }: { params: { id: string } }) {
  const product = await db.getWorkspaceState(params.id);
  return (
    <script
      type="application/ld+json"
      dangerouslySetInnerHTML={{ __html: JSON.stringify(product).replace(/"/g, "\\u0022") }}
    />
  );
}
