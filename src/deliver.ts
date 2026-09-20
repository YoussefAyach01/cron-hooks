import { createHmac } from 'node:crypto';
import type { Handler } from 'pg-jobq';
import type { Pool } from './db.js';
import { safeFetch, type SafeFetchOptions, type SafeFetchResult } from './ssrf.js';

export const QUEUE = 'cron-hooks';

export interface DeliverPayload {
  hookId: string;
  scheduledFor: string;
  manual?: boolean;
}

export function sign(secret: string, timestamp: number, body: string): string {
  return 'sha256=' + createHmac('sha256', secret).update(`${timestamp}.${body}`).digest('hex');
}

export interface DeliverOptions {
  allowPrivate?: boolean;
  timeoutMs?: number;
  fetcher?: (url: string, o: SafeFetchOptions) => Promise<SafeFetchResult>;
}

/**
 * Job handler. Throwing makes pg-jobq retry with backoff (3 attempts total), and every attempt is
 * recorded as a delivery row so the customer can see exactly what happened.
 */
export function makeDeliverHandler(pool: Pool, opts: DeliverOptions = {}): Handler<DeliverPayload> {
  const fetcher = opts.fetcher ?? safeFetch;
  return async (job) => {
    const { hookId, manual } = job.payload;
    const { rows } = await pool.query(
      'select url, method, headers, body, secret, enabled from hooks where id = $1',
      [hookId],
    );
    const hook = rows[0];
    if (!hook || (!hook.enabled && !manual)) return; // deleted or paused since it was scheduled

    const body: string = hook.body ?? '';
    const ts = Math.floor(Date.now() / 1000);
    const headers: Record<string, string> = {
      ...hook.headers,
      'X-CronHooks-Hook-Id': hookId,
      'X-CronHooks-Timestamp': String(ts),
      'X-CronHooks-Attempt': String(job.attempts),
      'X-CronHooks-Signature': sign(hook.secret, ts, body),
    };
    const hasBody = hook.method !== 'GET';
    if (hasBody && body && !Object.keys(headers).some((k) => k.toLowerCase() === 'content-type')) {
      headers['Content-Type'] = 'application/json';
    }
    const record = (
      ok: boolean,
      status: number | null,
      error: string | null,
      snippet: string | null,
      ms: number | null,
    ) =>
      pool.query(
        'insert into deliveries (hook_id, attempt, ok, status_code, error, response_snippet, duration_ms) values ($1,$2,$3,$4,$5,$6,$7)',
        [hookId, job.attempts, ok, status, error, snippet, ms],
      );

    const started = Date.now();
    let res: SafeFetchResult;
    try {
      res = await fetcher(hook.url, {
        method: hook.method,
        headers,
        body: hasBody ? body : undefined,
        allowPrivate: opts.allowPrivate,
        timeoutMs: opts.timeoutMs ?? 10_000,
      });
    } catch (e) {
      const msg = (e instanceof Error ? e.message : String(e)).slice(0, 300);
      await record(false, null, msg, null, Date.now() - started);
      throw new Error(msg, { cause: e });
    }
    const ok = res.status >= 200 && res.status < 300;
    await record(ok, res.status, ok ? null : `HTTP ${res.status}`, res.bodySnippet, res.durationMs);
    if (!ok) throw new Error(`HTTP ${res.status}`);
  };
}
