import { describe, expect, it } from 'vitest';
import { CronError, minIntervalMinutes, nextRun } from '../src/cron.js';

const from = new Date('2026-09-20T10:00:00Z');

describe('cron helpers', () => {
  it('computes the next run', () => {
    expect(nextRun('*/15 * * * *', 'UTC', from).toISOString()).toBe('2026-09-20T10:15:00.000Z');
  });
  it('respects timezones (Africa/Casablanca is UTC+1, no DST)', () => {
    expect(nextRun('0 12 * * *', 'Africa/Casablanca', from).toISOString()).toBe(
      '2026-09-20T11:00:00.000Z',
    );
  });
  it('finds the minimum gap, including irregular schedules', () => {
    expect(minIntervalMinutes('*/5 * * * *', 'UTC', from)).toBe(5);
    expect(minIntervalMinutes('0 * * * *', 'UTC', from)).toBe(60);
    expect(minIntervalMinutes('0,1 * * * *', 'UTC', from)).toBe(1);
  });
  it('throws CronError for garbage', () => {
    expect(() => minIntervalMinutes('not cron', 'UTC')).toThrow(CronError);
    expect(() => nextRun('99 * * * *', 'UTC', from)).toThrow(CronError);
  });
});
