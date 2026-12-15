export function formatUser(user: { name: string }, includeEmail: boolean): string {
  return `Name: ${user.name}`;
}
