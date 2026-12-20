import type { Database } from "./database.types";

export type TableName = keyof Database["public"]["Tables"];
export type Row<T extends TableName> = Database["public"]["Tables"][T]["Row"];
export type NewRow<T extends TableName> = Database["public"]["Tables"][T]["Insert"];
