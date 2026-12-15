import { Avatar } from "./Avatar";

interface Account {
  name: string;
  avatarUrl: string;
  ssn: string;
  sessionToken: string;
}

// PLANT: Avatar needs a name and a photo, and is handed the whole account, so the national id and the session token
// enter React's component tree even though neither is rendered.
export function AccountHeader({ account }: { account: Account }) {
  return <Avatar user={account} />;
}
