import { redirect } from "@remix-run/node";

// BENIGN (N-REDIRECT-FIXED-SEGMENT, GitLab #1588): the request supplies only an id inside a destination
// whose first path segment is fixed in this file. `/` followed by an ordinary path character is a
// path-absolute reference, so whatever the id holds (`//evil`, `\evil`, `../..`) the browser stays on
// this origin. One template-literal and one concatenation spelling.
export async function action({ request }: { request: Request }) {
  const { transferId, shipmentId } = await request.json();
  if (shipmentId) throw redirect("/x/shipment/" + shipmentId);
  const url = `/x/stock-transfer/${transferId}/details`;
  throw redirect(url);
}
