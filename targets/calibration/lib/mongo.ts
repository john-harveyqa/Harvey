// Support module for the NoSQL route fixtures (GitLab #2981): a document-store handle with the collection API the
// routes call, kept in memory so the calibration app builds without a Mongo driver.
type Doc = Record<string, unknown>;
const collections = new Map<string, Doc[]>();

export const db = {
  collection(name: string) {
    const rows = collections.get(name) ?? [];
    collections.set(name, rows);
    return {
      async findOne(_filter: Doc): Promise<Doc | null> {
        return rows[0] ?? null;
      },
    };
  },
};
