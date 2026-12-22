import { createQueue } from 'pg-jobq';
import type { Pool } from './db.js';
import { nextRun } from './cron.js';
import { QUEUE, type DeliverPayload } from './deliver.js';

/**
 * One scheduler pass. In a single transaction: lock due hooks (SKIP LOCKED, so several instances
 * can run this safely), enqueue one delivery job each, and move next_run_at forward. Because the
 * enqueue and the reschedule commit together, a crash cannot queue a run twice or drop it.
 * Missed runs (downtime) fire once, not once per missed slot.
 */
export async function schedulerTick(pool: Pool, now = new Date(), batch = 200): Promise<number> {
  const c = await pool.connect();
  try {
    await c.query('begin');
    const queue = createQueue({ db: c });
    const { rows } = await c.query<{
      id: string;
      cron: string;
      timezone: string;
      next_run_at: Date;
    }>(
      'select id, cron, timezone, next_run_at from hooks where enabled and next_run_at <= $1 order by next_run_at limit $2 for update skip locked',
      [now, batch],
    );
    for (const h of rows) {
      const payload: DeliverPayload = { hookId: h.id, scheduledFor: h.next_run_at.toISOString() };
      await queue.enqueue('deliver', payload, { queue: QUEUE, maxAttempts: 3 });
      let next: Date | null = null;
      try {
        next = nextRun(h.cron, h.timezone, now);
      } catch {
        // Cannot happen for validated hooks; pause rather than loop forever.
      }
      await c.query(
        'update hooks set next_run_at = coalesce($2::timestamptz, next_run_at), enabled = ($2::timestamptz is not null) where id = $1',
        [h.id, next],
      );
    }
    await c.query('commit');
    return rows.length;
  } catch (e) {
    await c.query('rollback').catch(() => undefined);
    throw e;
  } finally {
    c.release();
  }
}

/** Housekeeping: drop old delivery history, manual-run counters and finished jobs. */
export async function prune(pool: Pool, keepDays = 30): Promise<void> {
  await pool.query("delete from deliveries where created_at < now() - ($1 * interval '1 day')", [
    keepDays,
  ]);
  await pool.query("delete from manual_runs where created_at < now() - interval '1 day'");
  await createQueue({ db: pool }).prune(24 * 3600 * 1000);
}
