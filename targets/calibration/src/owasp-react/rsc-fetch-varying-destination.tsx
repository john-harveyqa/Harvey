// OWASP React Security CS (merged, PR #2196), SSR: "Validate User Input Before Server-Side Fetch
// Calls". The merged sheet drops the pinned revision's regex-on-the-id example and adds: "If
// destinations must vary, apply the sheet's destination validation and redirect controls;
// validating a path segment alone does not prevent SSRF." Here the numeric id IS validated, but the
// HOST of the request comes from the route as well, so the validation guards the wrong part.

import { Product } from "./product";

export async function RegionalProductPage({ params }: { params: { region: string; id: string } }) {
  if (!/^\d+$/.test(params.id)) throw new Error("Invalid product ID");
  const res = await fetch(`http://${params.region}.internal.company.internal/products/${params.id}`);
  return <Product data={await res.json()} />;
}
