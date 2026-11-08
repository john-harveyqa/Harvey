// #1444 negative control — M4-N-DIV-PAYLOAD-LOG.
// Two request-logging helpers written to one template: the completed request is logged at `info`
// with its status code, the failed one at `warn` with the failure's own fields. The method differs
// (a different log level) and so does the payload object passed to it, and nothing else does. That
// is the inbox-zero api-middleware.ts logApiRequestCompleted/logApiRequestFailed pair read as FALSE
// in #1444: two log calls, not one check that drifted. No object passed to either call names a
// query filter, a tenant key or an owner key, so the payload is explained like a plain argument.
// Its sibling positive is member-invite-tenant.ts, where the payload DOES name the tenant.
import type { RequestLogger } from "./login-shim";

function failureFields(error: unknown): Record<string, unknown> {
  return error instanceof Error ? { errorName: error.name, errorMessage: error.message } : { errorMessage: String(error) };
}

export function logRequestCompleted({ logger, response, startedAt }: { logger: RequestLogger; response: Response; startedAt: number }) {
  logger.info("Upstream request completed", {
    durationMs: Date.now() - startedAt,
    statusCode: response.status,
    route: "proxy",
  });
}

export function logRequestFailed({ logger, error, startedAt }: { logger: RequestLogger; error: unknown; startedAt: number }) {
  logger.warn("Upstream request failed", {
    durationMs: Date.now() - startedAt,
    ...failureFields(error),
    route: "proxy",
  });
}
