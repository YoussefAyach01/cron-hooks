import { randomBytes } from 'node:crypto';
import { z } from 'zod';
import { PLANS, type Plan } from './config.js';
import { CronError, minIntervalMinutes, nextRun } from './cron.js';
import type { Pool } from './db.js';
import { checkUrlSyntax, SsrfError, type TargetPolicy } from './ssrf.js';

export class LimitError extends Error {}

export interface Hook {
  id: string;
  name: string;
  url: string;
  method: string;
  headers: Record<string, string>;
  body: string | null;
  cron: string;
  timezone: string;
  enabled: boolean;
  nextRunAt: Date;
  createdAt: Date;
  updatedAt: Date;
}
interface Row {
  id: string;
  name: string;
  url: string;
  method: string;
  headers: Record<string, string>;
  body: string | null;
  cron: string;
  timezone: string;
  enabled: boolean;
  next_run_at: Date;
  created_at: Date;
  updated_at: Date;
}
const toHook = (r: Row): Hook => ({
  id: r.id,
  name: r.name,
  url: r.url,
  method: r.method,
  headers: r.headers,
  body: r.body,
  cron: r.cron,
  timezone: r.timezone,
  enabled: r.enabled,
  nextRunAt: r.next_run_at,
  createdAt: r.created_at,
  updatedAt: r.updated_at,
});

const RESERVED =
  /^(host|content-length|connection|transfer-encoding|upgrade|te|trailer|proxy-.*|x-cronhooks-.*)$/i;
const headersSchema = z
  .record(
    z.string().regex(/^[A-Za-z0-9-]{1,64}$/, 'invalid header name'),
    z
      .string()
      .max(512)
      .regex(/^[^\r\n]*$/, 'invalid header value'),
  )
  .refine((h) => Object.keys(h).length <= 20, 'at most 20 headers')
  .refine((h) => Object.keys(h).every((k) => !RESERVED.test(k)), 'reserved header name');

const tzSchema = z
  .string()
  .max(64)
  .refine((tz) => {
    try {
      new Intl.DateTimeFormat('en', { timeZone: tz });
      return true;
    } catch {
      return false;
    }
  }, 'unknown timezone');

export const createHookSchema = z.object({
  name: z.string().trim().min(1).max(100),
  url: z.string().max(2048),
  method: z.enum(['GET', 'POST', 'PUT', 'PATCH', 'DELETE']).default('POST'),
  headers: headersSchema.default({}),
  body: z.string().max(10_000).nullable().optional(),
  cron: z.string().trim().min(1).max(100),
  timezone: tzSchema.default('UTC'),
  enabled: z.boolean().default(true),
});
export const patchHookSchema = createHookSchema.partial();
export type CreateHook = z.infer<typeof createHookSchema>;

/** Validates URL policy + cron + plan interval. Throws SsrfError / CronError / LimitError. */
function validate(
  h: Pick<CreateHook, 'url' | 'cron' | 'timezone'>,
  plan: Plan,
  policy: TargetPolicy,
  now: Date,
) {
  checkUrlSyntax(h.url, policy);
  const gap = minIntervalMinutes(h.cron, h.timezone, now);
  if (gap < PLANS[plan].minIntervalMinutes) {
    throw new LimitError(
      `Your ${plan} plan allows at most one run every ${PLANS[plan].minIntervalMinutes} minutes`,
    );
  }
}

export async function createHook(
  pool: Pool,
  key: { id: string; plan: Plan },
  input: CreateHook,
  policy: TargetPolicy,
  now = new Date(),
): Promise<Hook & { secret: string }> {
  validate(input, key.plan, policy, now);
  const c = await pool.connect();
  try {
    await c.query('begin');
    // Lock the owner row so two concurrent creates cannot both slip under the plan limit.
    await c.query('select 1 from api_keys where id = $1 for update', [key.id]);
    const { rows: cnt } = await c.query<{ n: string }>(
      'select count(*) n from hooks where api_key_id = $1',
      [key.id],
    );
    if (Number(cnt[0]!.n) >= PLANS[key.plan].maxHooks) {
      throw new LimitError(`Your ${key.plan} plan allows ${PLANS[key.plan].maxHooks} hooks`);
    }
    const secret = `whsec_${randomBytes(24).toString('base64url')}`;
    const { rows } = await c.query<Row>(
      `insert into hooks (api_key_id, name, url, method, headers, body, cron, timezone, secret, enabled, next_run_at)
       values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) returning *`,
      [
        key.id,
        input.name,
        input.url,
        input.method,
        JSON.stringify(input.headers),
        input.body ?? null,
        input.cron,
        input.timezone,
        secret,
        input.enabled,
        nextRun(input.cron, input.timezone, now),
      ],
    );
    await c.query('commit');
    return { ...toHook(rows[0]!), secret };
  } catch (e) {
    await c.query('rollback').catch(() => undefined);
    throw e;
  } finally {
    c.release();
  }
}

export async function getHook(pool: Pool, keyId: string, id: string): Promise<Hook | null> {
  // Ownership is part of the WHERE clause: another customer's hook looks the same as a missing one.
  const { rows } = await pool.query<Row>('select * from hooks where id = $1 and api_key_id = $2', [
    id,
    keyId,
  ]);
  return rows[0] ? toHook(rows[0]) : null;
}

const enc = (o: unknown) => Buffer.from(JSON.stringify(o)).toString('base64url');
function dec<T>(s: string | undefined): T | null {
  if (!s) return null;
  try {
    return JSON.parse(Buffer.from(s, 'base64url').toString()) as T;
  } catch {
    return null;
  }
}

export async function listHooks(pool: Pool, keyId: string, limit: number, cursor?: string) {
  const cur = dec<{ t: string; id: string }>(cursor);
  const { rows } = await pool.query<Row>(
    `select * from hooks where api_key_id = $1
       and ($2::timestamptz is null or (created_at, id) < ($2::timestamptz, $3::uuid))
     order by created_at desc, id desc limit $4`,
    [keyId, cur?.t ?? null, cur?.id ?? null, limit + 1],
  );
  const page = rows.slice(0, limit);
  const last = page.at(-1);
  return {
    items: page.map(toHook),
    nextCursor:
      rows.length > limit && last ? enc({ t: last.created_at.toISOString(), id: last.id }) : null,
  };
}

export async function patchHook(
  pool: Pool,
  key: { id: string; plan: Plan },
  id: string,
  patch: z.infer<typeof patchHookSchema>,
  policy: TargetPolicy,
  now = new Date(),
): Promise<Hook | null> {
  const cur = await getHook(pool, key.id, id);
  if (!cur) return null;
  const m = { ...cur, ...patch, body: patch.body === undefined ? cur.body : patch.body };
  validate(m, key.plan, policy, now);
  const { rows } = await pool.query<Row>(
    `update hooks set name=$3, url=$4, method=$5, headers=$6, body=$7, cron=$8, timezone=$9, enabled=$10,
            next_run_at = $11, updated_at = now()
      where id=$1 and api_key_id=$2 returning *`,
    [
      id,
      key.id,
      m.name,
      m.url,
      m.method,
      JSON.stringify(m.headers),
      m.body,
      m.cron,
      m.timezone,
      m.enabled,
      nextRun(m.cron, m.timezone, now),
    ],
  );
  return rows[0] ? toHook(rows[0]) : null;
}

export async function deleteHook(pool: Pool, keyId: string, id: string): Promise<boolean> {
  const r = await pool.query('delete from hooks where id = $1 and api_key_id = $2', [id, keyId]);
  return r.rowCount === 1;
}

export interface Delivery {
  id: number;
  attempt: number;
  ok: boolean;
  statusCode: number | null;
  error: string | null;
  responseSnippet: string | null;
  durationMs: number | null;
  createdAt: Date;
}
export async function listDeliveries(
  pool: Pool,
  keyId: string,
  hookId: string,
  limit: number,
  cursor?: string,
) {
  const cur = dec<{ id: number }>(cursor);
  const { rows } = await pool.query(
    `select d.id, d.attempt, d.ok, d.status_code, d.error, d.response_snippet, d.duration_ms, d.created_at
       from deliveries d join hooks h on h.id = d.hook_id
      where d.hook_id = $1 and h.api_key_id = $2 and ($3::bigint is null or d.id < $3::bigint)
      order by d.id desc limit $4`,
    [hookId, keyId, cur?.id ?? null, limit + 1],
  );
  const page = rows.slice(0, limit);
  const items: Delivery[] = page.map((r) => ({
    id: Number(r.id),
    attempt: r.attempt,
    ok: r.ok,
    statusCode: r.status_code,
    error: r.error,
    responseSnippet: r.response_snippet,
    durationMs: r.duration_ms,
    createdAt: r.created_at,
  }));
  return { items, nextCursor: rows.length > limit ? enc({ id: items.at(-1)!.id }) : null };
}

export { CronError, SsrfError };
