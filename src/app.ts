import { Hono, type Context } from 'hono';
import { createHash, timingSafeEqual } from 'node:crypto';
import { z } from 'zod';
import { createQueue } from 'pg-jobq';
import { PLANS, type Config } from './config.js';
import { CronError } from './cron.js';
import type { Pool } from './db.js';
import { QUEUE, type DeliverPayload } from './deliver.js';
import {
  LimitError,
  createHook,
  createHookSchema,
  deleteHook,
  getHook,
  listDeliveries,
  listHooks,
  patchHook,
  patchHookSchema,
} from './hooks.js';
import { createKey, findKey, revokeKey, type ApiKey } from './keys.js';
import { SsrfError } from './ssrf.js';

type Status = 400 | 401 | 404 | 422 | 429 | 500;
const err = (c: Context, s: Status, code: string, message: string, details?: unknown) =>
  c.json({ error: { code, message, ...(details ? { details } : {}) } }, s);

const sha = (s: string) => createHash('sha256').update(s).digest();
const safeEqual = (a: string, b: string) => timingSafeEqual(sha(a), sha(b));

/** Fixed-window in-memory limiter (single instance). */
class Limiter {
  private m = new Map<string, { start: number; n: number }>();
  constructor(
    private limit: number,
    private windowMs = 60_000,
  ) {}
  ok(id: string, now = Date.now()) {
    const cur = this.m.get(id);
    if (!cur || now - cur.start >= this.windowMs) {
      this.m.set(id, { start: now, n: 1 });
      if (this.m.size > 10_000)
        for (const [k, v] of this.m) if (now - v.start >= this.windowMs) this.m.delete(k);
      return true;
    }
    return ++cur.n <= this.limit;
  }
}

const uuid = z.string().uuid();
const pageSchema = z.object({
  limit: z.coerce.number().int().min(1).max(100).default(20),
  cursor: z.string().max(500).optional(),
});

export function createApp(pool: Pool, config: Config) {
  const app = new Hono<{ Variables: { key: ApiKey } }>();
  const policy = { allowPrivate: config.ALLOW_PRIVATE_TARGETS === '1' };
  const apiLimiter = new Limiter(120);
  const adminLimiter = new Limiter(60);
  const queue = createQueue({ db: pool });

  app.use('*', async (c, next) => {
    await next();
    c.header('X-Content-Type-Options', 'nosniff');
    c.header('Referrer-Policy', 'no-referrer');
    c.header('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
    c.header('Content-Security-Policy', "default-src 'none'; frame-ancestors 'none'");
    c.header('Cache-Control', 'no-store');
  });

  app.get('/health', async (c) => {
    await pool.query('select 1');
    return c.json({ ok: true });
  });

  // ---- admin ----
  app.use('/admin/*', async (c, next) => {
    if (!adminLimiter.ok('admin')) return err(c, 429, 'RATE_LIMITED', 'Too many admin requests.');
    const auth = c.req.header('authorization') ?? '';
    const tok = auth.startsWith('Bearer ') ? auth.slice(7) : '';
    if (!tok || !safeEqual(tok, config.ADMIN_TOKEN))
      return err(c, 401, 'UNAUTHORIZED', 'Admin token required.');
    await next();
  });
  const keySchema = z.object({
    label: z.string().trim().min(1).max(80),
    plan: z.enum(['free', 'pro']).default('free'),
  });
  app.post('/admin/keys', async (c) => {
    const p = keySchema.safeParse(await c.req.json().catch(() => null));
    if (!p.success)
      return err(c, 400, 'VALIDATION_FAILED', p.error.issues[0]?.message ?? 'Invalid body.');
    const k = await createKey(pool, p.data.label, p.data.plan);
    return c.json({ ...k, note: 'Store this key now. It cannot be shown again.' }, 201);
  });
  app.delete('/admin/keys/:id', async (c) => {
    const id = uuid.safeParse(c.req.param('id'));
    if (!id.success || !(await revokeKey(pool, id.data)))
      return err(c, 404, 'NOT_FOUND', 'No such active key.');
    return c.body(null, 204);
  });

  // ---- customer API (default deny: everything under /v1 needs a key) ----
  app.use('/v1/*', async (c, next) => {
    const auth = c.req.header('authorization') ?? '';
    const raw = auth.startsWith('Bearer ') ? auth.slice(7) : '';
    const key = raw ? await findKey(pool, raw) : null;
    if (!key) return err(c, 401, 'INVALID_API_KEY', 'Missing or invalid API key.');
    if (!apiLimiter.ok(key.id)) return err(c, 429, 'RATE_LIMITED', 'Too many requests.');
    c.set('key', key);
    await next();
  });

  const mapErrors = (c: Context, e: unknown) => {
    if (e instanceof SsrfError) return err(c, 422, 'URL_NOT_ALLOWED', e.message);
    if (e instanceof CronError) return err(c, 422, 'INVALID_CRON', e.message);
    if (e instanceof LimitError) return err(c, 422, 'PLAN_LIMIT', e.message);
    throw e;
  };
  const invalid = (c: Context, e: z.ZodError) =>
    err(
      c,
      400,
      'VALIDATION_FAILED',
      e.issues[0] ? `${e.issues[0].path.join('.')}: ${e.issues[0].message}` : 'Invalid input.',
      e.issues.map((i) => ({ path: i.path.join('.'), message: i.message })),
    );

  app.post('/v1/hooks', async (c) => {
    const p = createHookSchema.safeParse(await c.req.json().catch(() => null));
    if (!p.success) return invalid(c, p.error);
    try {
      const h = await createHook(pool, c.get('key'), p.data, policy);
      return c.json(
        { ...h, note: 'Keep the secret to verify signatures; it is only shown once.' },
        201,
      );
    } catch (e) {
      return mapErrors(c, e);
    }
  });

  app.get('/v1/hooks', async (c) => {
    const q = pageSchema.safeParse(c.req.query());
    if (!q.success) return invalid(c, q.error);
    return c.json(await listHooks(pool, c.get('key').id, q.data.limit, q.data.cursor));
  });

  app.get('/v1/hooks/:id', async (c) => {
    const id = uuid.safeParse(c.req.param('id'));
    const h = id.success ? await getHook(pool, c.get('key').id, id.data) : null;
    return h ? c.json(h) : err(c, 404, 'NOT_FOUND', 'Hook not found.');
  });

  app.patch('/v1/hooks/:id', async (c) => {
    const id = uuid.safeParse(c.req.param('id'));
    if (!id.success) return err(c, 404, 'NOT_FOUND', 'Hook not found.');
    const p = patchHookSchema.safeParse(await c.req.json().catch(() => null));
    if (!p.success) return invalid(c, p.error);
    try {
      const h = await patchHook(pool, c.get('key'), id.data, p.data, policy);
      return h ? c.json(h) : err(c, 404, 'NOT_FOUND', 'Hook not found.');
    } catch (e) {
      return mapErrors(c, e);
    }
  });

  app.delete('/v1/hooks/:id', async (c) => {
    const id = uuid.safeParse(c.req.param('id'));
    if (!id.success || !(await deleteHook(pool, c.get('key').id, id.data)))
      return err(c, 404, 'NOT_FOUND', 'Hook not found.');
    return c.body(null, 204);
  });

  app.get('/v1/hooks/:id/deliveries', async (c) => {
    const id = uuid.safeParse(c.req.param('id'));
    const q = pageSchema.safeParse(c.req.query());
    if (!q.success) return invalid(c, q.error);
    if (!id.success || !(await getHook(pool, c.get('key').id, id.data)))
      return err(c, 404, 'NOT_FOUND', 'Hook not found.');
    return c.json(
      await listDeliveries(pool, c.get('key').id, id.data, q.data.limit, q.data.cursor),
    );
  });

  // Fire now. Queued (202) because delivery can take seconds and retries.
  app.post('/v1/hooks/:id/run', async (c) => {
    const key = c.get('key');
    const id = uuid.safeParse(c.req.param('id'));
    const h = id.success ? await getHook(pool, key.id, id.data) : null;
    if (!h) return err(c, 404, 'NOT_FOUND', 'Hook not found.');
    const { rows } = await pool.query<{ n: string }>(
      "select count(*) n from manual_runs where api_key_id = $1 and created_at > now() - interval '1 hour'",
      [key.id],
    );
    if (Number(rows[0]!.n) >= PLANS[key.plan].manualRunsPerHour) {
      return err(
        c,
        429,
        'RATE_LIMITED',
        `Manual runs are limited to ${PLANS[key.plan].manualRunsPerHour} per hour on your plan.`,
      );
    }
    await pool.query('insert into manual_runs (api_key_id) values ($1)', [key.id]);
    const payload: DeliverPayload = {
      hookId: h.id,
      scheduledFor: new Date().toISOString(),
      manual: true,
    };
    const job = await queue.enqueue('deliver', payload, { queue: QUEUE, maxAttempts: 1 });
    return c.json({ queued: true, jobId: job.id }, 202);
  });

  app.notFound((c) => err(c, 404, 'NOT_FOUND', 'Route not found.'));
  app.onError((e, c) => {
    console.error(e);
    return err(c, 500, 'INTERNAL', 'Something went wrong.');
  });
  return app;
}
