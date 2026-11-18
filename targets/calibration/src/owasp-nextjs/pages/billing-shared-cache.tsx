// OWASP Next.js Security CS, "Scope Caches to Their Audiences": "Do not add shared `Cache-Control`
// directives to personalized `getServerSideProps` responses." This page reads the caller's session
// and then lets a CDN keep the personalized response for ten minutes. The read is column-narrowed on
// purpose: a whole-row return is a different defect (pages/account-record.tsx) and would score here.
import { getSession } from "../lib/session";
import { db } from "../lib/db";

export async function getServerSideProps({ req, res }: { req: unknown; res: { setHeader(k: string, v: string): void } }) {
  const session = await getSession(req);
  const invoices = await db.invoice.findMany({ where: { ownerId: session.user.id }, select: { id: true, total: true } });
  res.setHeader("Cache-Control", "public, s-maxage=600, stale-while-revalidate=59");
  return { props: { invoices } };
}

export default function Billing({ invoices }: { invoices: unknown[] }) {
  return <p>{invoices.length} invoices</p>;
}
