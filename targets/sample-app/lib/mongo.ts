// Support module for the NoSQL route fixtures (the sample app): a document-store handle with the collection API the
// routes call, kept in memory so the app builds without a Mongo driver. It evaluates the filter it is given: a plain
// value is equality, and an operator object ($regex, $ne, $in) is evaluated. What a route lets reach it is the route's
// business; there is no $where and no code evaluation here.
type Doc = Record<string, unknown>;

const seed: Record<string, Doc[]> = {
  users: [
    { name: "alice", role: "member", apiKey: "member-key-1" },
    { name: "admin", role: "admin", apiKey: "admin-key-9" },
  ],
};
const collections = new Map<string, Doc[]>();

function rowsOf(name: string): Doc[] {
  let rows = collections.get(name);
  if (!rows) {
    rows = (seed[name] ?? []).map((row) => ({ ...row }));
    collections.set(name, rows);
  }
  return rows;
}

function matches(value: unknown, condition: unknown): boolean {
  if (condition === null || typeof condition !== "object" || Array.isArray(condition)) return value === condition;
  return Object.entries(condition as Doc).every(([operator, operand]) => {
    switch (operator) {
      case "$regex": return typeof value === "string" && new RegExp(String(operand)).test(value);
      case "$ne": return value !== operand;
      case "$in": return Array.isArray(operand) && operand.includes(value);
      default: return false;
    }
  });
}

export const db = {
  collection(name: string) {
    const rows = rowsOf(name);
    return {
      async findOne(filter: Doc): Promise<Doc | null> {
        return rows.find((row) => Object.entries(filter).every(([field, condition]) => matches(row[field], condition))) ?? null;
      },
    };
  },
};
