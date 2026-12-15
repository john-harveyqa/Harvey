export function Avatar({ user }: { user: { name: string; avatarUrl: string } }) {
  return <img alt={user.name} src={user.avatarUrl} />;
}
