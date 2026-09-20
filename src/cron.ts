import { CronExpressionParser } from 'cron-parser';

export class CronError extends Error {}

const SAMPLES = 12;

/** Next run strictly after `from`. Throws CronError on a bad expression or timezone. */
export function nextRun(expr: string, tz: string, from: Date): Date {
  try {
    return CronExpressionParser.parse(expr, { currentDate: from, tz }).next().toDate();
  } catch (e) {
    throw new CronError(e instanceof Error ? e.message : 'Invalid cron expression');
  }
}

/**
 * Validates the expression and returns the smallest gap (minutes) between the next few runs.
 * Sampling several runs catches irregular schedules like "0,1 * * * *".
 */
export function minIntervalMinutes(expr: string, tz: string, from = new Date()): number {
  let parsed;
  try {
    parsed = CronExpressionParser.parse(expr, { currentDate: from, tz });
  } catch (e) {
    throw new CronError(e instanceof Error ? e.message : 'Invalid cron expression');
  }
  let prev = parsed.next().toDate().getTime();
  let min = Infinity;
  for (let i = 0; i < SAMPLES; i++) {
    const t = parsed.next().toDate().getTime();
    min = Math.min(min, (t - prev) / 60_000);
    prev = t;
  }
  return min;
}
