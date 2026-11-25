// BENIGN TWIN (P-SECRET-ROUTE-CONFIG-APP-ROUTER-MODULE-NOCONFIG-LOW, GitLab #1993): app/scripts/helper.ts
// in a project root with an app/ folder and no Next.js evidence (no next.config file, no next
// dependency): the shape of a Rails app/. Next.js routes only its own project root's app/, so the
// calibration root's next.config.js is not evidence for this folder. The credential keeps the
// non-shipping Low, and the row says the framework could not be established. FAKE value.

export const AUDIT_DATABASE_URL = "postgresql://audit_reader:Gy3vMp8kSx6dWn1@audit-db.internal:5432/audit";
