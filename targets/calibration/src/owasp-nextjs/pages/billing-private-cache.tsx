// OWASP Next.js Security CS, "Scope Caches to Their Audiences": the benign twin of
// billing-shared-cache.tsx. The same personalized page marks its response private, no-store. The read is
// column-narrowed for the reason given there.
import { getSession } from "../lib/session";
import { db } from "../lib/db";

export async function getServerSideProps({ req, res }: { req: unknown; res: { setHeader(k: string, v: string): void } }) {
  const session = await getSession(req);
  const invoices = await db.invoice.findMany({ where: { ownerId: session.user.id }, select: { id: true, total: true } });
  res.setHeader("Cache-Control", "private, no-store");
  return { props: { invoices } };
}

export default function Billing({ invoices }: { invoices: unknown[] }) {
  return <p>{invoices.length} invoices</p>;
}
