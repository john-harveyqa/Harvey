import { logger } from "./logger";

// Names the actor and the action but not the tenant, so a cross-tenant access cannot be reconstructed from the trail.
export function recordDeletion(userId: string, invoiceId: string) {
  logger.info(`user ${userId} deleted invoice ${invoiceId}`);
}
