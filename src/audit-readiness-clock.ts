/**
 * GitLab#3215: the two clocks of a contained readiness stage, and the only orderings Harvey reads between them.
 *
 * Harvey's controller stamps a stage's `queuedAt`, `startedAt`, `firstByteAt`, `endedAt` and terminal namespace observation on its own
 * clock. The container runtime's host stamps the stage container's own start and end (`State.StartedAt`, `State.FinishedAt`) and,
 * through the observer that is PID 1 in the container, the target's `spawnedAt`, `exit.at`, `close.at` and the observer's signal
 * attempts. On macOS that host is a virtual machine whose clock is not the controller's. MEASURED 2026-12-20 on Colima's default VM
 * (Docker 29.2.1) by the daemon's own clock reading: Lima's guest agent set the VM's clock back to the host's once it had drifted
 * 113 ms or more, while an offset of 88 ms stood, and at 88 ms ahead the observer's close of a fast stage fell after the controller's
 * end of it. So a time from one clock is never compared with a time from the other. Each clock is ordered on its own, and the two are
 * joined by readings of the daemon's clock (`GET /info` `SystemTime`) that the controller brackets with its own: one taken before the
 * container starts and one after its end is observed. The daemon readings bracket the container's start and end on the daemon's
 * clock, and the controller readings bracket the daemon readings inside the stage's window on the controller's clock, so the stage's
 * work lies inside that window without either clock being read against the other. A stage does not get to set the clock: its container holds
 * no CAP_SYS_TIME (MEASURED 2026-12-20: `date -s` as root in a container with the stage's capabilities is refused), and the realtime
 * clock has no namespace.
 *
 * The same readings measure the daemon's offset from the controller, which the receipt records. An offset beyond
 * DAEMON_CLOCK_OFFSET_BOUND_MS, a reading that could not be taken, or daemon times out of order leaves the stage's containment
 * evidence without that proof, a reason of its own, so the stage does not pass.
 */

/** The largest offset, either way, between the daemon's clock and the controller's that a passing stage may carry. */
export const DAEMON_CLOCK_OFFSET_BOUND_MS = 2_000;

/** One reading of the daemon's clock, `daemonAt`, taken between two readings of the controller's own. */
export interface DaemonClockSample { requestedAt: string; daemonAt: string; answeredAt: string }

/** The daemon's clock minus the controller's, in whole milliseconds, as one sample bounds it. */
interface DaemonClockOffset { low: number; high: number }

type DaemonClockStatus = "verified" | "container-times-unread" | "daemon-times-out-of-order" | "offset-unread" | "offset-beyond-bound";

export interface DaemonClockEvidence {
  /** The daemon's own record of the stage container's start and end, on its clock; null when the ended container did not report both. */
  container: { startedAt: string; finishedAt: string } | null;
  /** Each null when the daemon's clock could not be read at that point. */
  samples: { beforeStart: DaemonClockSample | null; afterEnd: DaemonClockSample | null };
  offsetMs: { beforeStart: DaemonClockOffset | null; afterEnd: DaemonClockOffset | null };
  offsetBoundMs: number;
  status: DaemonClockStatus;
}

const RFC3339 = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})$/;

/**
 * A daemon time (RFC 3339 with up to nine fractional digits, in UTC or with an offset, as Docker reports `SystemTime` and container
 * state times) as the UTC millisecond it falls in; null for anything else, and for Docker's zero time, which means "not set".
 */
export function daemonInstant(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const match = RFC3339.exec(value);
  if (!match) return null;
  const whole = Date.parse(`${value.slice(0, 19)}${match[2]}`);
  if (!Number.isFinite(whole) || whole <= 0) return null;
  return new Date(whole + Number((match[1] ?? "").padEnd(3, "0").slice(0, 3))).toISOString();
}

/**
 * Every millisecond the offset can take given the sample. Each time is the millisecond it falls in, so the daemon's reading lies in
 * [daemonAt, daemonAt + 1) and was taken at a controller time in [requestedAt, answeredAt + 1).
 */
function daemonClockOffset(sample: DaemonClockSample): DaemonClockOffset {
  const daemon = Date.parse(sample.daemonAt);
  return { low: daemon - Date.parse(sample.answeredAt) - 1, high: daemon - Date.parse(sample.requestedAt) + 1 };
}

/**
 * What the daemon's times show, from its own times alone: its reading before the start, the container's start, every observer time,
 * the container's end and its reading after the end must come in that order on its clock. Then both offsets must have been measured
 * and lie within the bound.
 */
function daemonClockStatus(record: Pick<DaemonClockEvidence, "container" | "samples">, observerTimes: readonly (string | null | undefined)[]): DaemonClockStatus {
  if (record.container === null) return "container-times-unread";
  const { beforeStart, afterEnd } = record.samples;
  const start = Date.parse(record.container.startedAt), end = Date.parse(record.container.finishedAt);
  const before = beforeStart ? Date.parse(beforeStart.daemonAt) : -Infinity, after = afterEnd ? Date.parse(afterEnd.daemonAt) : Infinity;
  // A time that does not parse compares false, so it reads as out of order.
  const inside = observerTimes.every((time) => typeof time !== "string" || (start <= Date.parse(time) && Date.parse(time) <= end));
  if (!(before <= start && start <= end && end <= after && inside)) return "daemon-times-out-of-order";
  if (!beforeStart || !afterEnd) return "offset-unread";
  const beyond = (offset: DaemonClockOffset) => Math.max(Math.abs(offset.low), Math.abs(offset.high)) > DAEMON_CLOCK_OFFSET_BOUND_MS;
  if (beyond(daemonClockOffset(beforeStart)) || beyond(daemonClockOffset(afterEnd))) return "offset-beyond-bound";
  return "verified";
}

/** Every time a contained stage's observer stamped, all on the daemon host's clock. */
export function observerTimes(process: { spawnedAt: string | null; exit: { at: string } | null; close: { at: string } | null; termination: { attempts: readonly { at: string }[] } }): (string | null)[] {
  return [process.spawnedAt, process.exit?.at ?? null, process.close?.at ?? null, ...process.termination.attempts.map((attempt) => attempt.at)];
}

/** The record the runner keeps for a started stage whose end it observed; the receipt requires it to be rebuilt the same from its parts. */
export function daemonClockEvidence(container: DaemonClockEvidence["container"], samples: DaemonClockEvidence["samples"], times: readonly (string | null)[]): DaemonClockEvidence {
  return {
    container, samples,
    offsetMs: { beforeStart: samples.beforeStart && daemonClockOffset(samples.beforeStart), afterEnd: samples.afterEnd && daemonClockOffset(samples.afterEnd) },
    offsetBoundMs: DAEMON_CLOCK_OFFSET_BOUND_MS,
    status: daemonClockStatus({ container, samples }, times),
  };
}
