// M4-N-DIV-WIDE-LOG-LEVELS, the harmless twin of M4-P-DUPDW-BANNER-TEXT: two log calls at different
// levels with their own messages and payloads (the documented shape of GitLab#1444). The method
// called differs and so does what is passed to it, so the pass reports nothing for them.
export function noteSyncFinished(logger: Console, startedAt: number, rows: number) {
  const elapsedMs = Date.now() - startedAt;
  logger.info("The catalogue sync finished cleanly", { elapsedMs, rows, outcome: "finished" });
  return { elapsedMs, recorded: true };
}

export function noteSyncAbandoned(logger: Console, startedAt: number, reason: string) {
  const elapsedMs = Date.now() - startedAt;
  logger.warn("The catalogue sync was abandoned early", { elapsedMs, reason, retry: false });
  return { elapsedMs, recorded: true };
}
