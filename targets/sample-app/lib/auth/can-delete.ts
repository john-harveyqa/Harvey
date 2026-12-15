export type Role = "admin" | "member";

// Only an admin may delete, and only a real resource.
export function canDelete(role: Role, resourceId: string): boolean {
  return role === "admin" && resourceId.length > 0;
}
