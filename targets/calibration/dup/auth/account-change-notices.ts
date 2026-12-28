// M4-P-DUPD-NOTICE-TEXT: two account-change notices copied from one another. The code is the same
// in both; only the message texts differ. jscpd does not report the pair (no identical run reaches
// its token floor), so the diverged-clone pass is what reports it, as duplicated code that differs
// only in data (M4-DUPD-*).
import type { Logger, Mailer } from "./login-shim";

export async function sendPasswordChangedNotice(mailer: Mailer, logger: Logger, recipient: string, at: Date) {
  const sentAt = at.toISOString();
  await mailer.send({
    to: recipient,
    subject: "Your password was changed",
    body: `The password on your profile was updated at ${sentAt}`,
  });
  logger.info("password change notice queued", { sentAt });
  return { delivered: true, label: "password change notice" };
}

export async function sendDeviceAddedNotice(mailer: Mailer, logger: Logger, recipient: string, at: Date) {
  const sentAt = at.toISOString();
  await mailer.send({
    to: recipient,
    subject: "A new device signed in",
    body: `A device we have not seen before signed in at ${sentAt}`,
  });
  logger.info("new device notice queued", { sentAt });
  return { delivered: true, label: "new device notice" };
}
