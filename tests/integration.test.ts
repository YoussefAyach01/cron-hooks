import http from 'node:http';
import type { AddressInfo } from 'node:net';
import pg from 'pg';
import { createQueue, type Queue, type Worker } from 'pg-jobq';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { createApp } from '../src/app.js';
import type { Config } from '../src/config.js';
import { migrate } from '../src/db.js';
import { QUEUE, makeDeliverHandler, sign } from '../src/deliver.js';
import { schedulerTick } from '../src/scheduler.js';

const DATABASE_URL =
  process.env.TEST_DATABASE_URL ?? 'postgres://cronhooks:cronhooks@localhost:3341/cronhooks';
const ADMIN = 'x'.repeat(32);
const cfg = (allow: '0' | '1'): Config => ({
  PORT: 3340,
  DATABASE_URL,
  ADMIN_TOKEN: ADMIN,
  ALLOW_PRIVATE_TARGETS: allow,
  RUN_WORKER: '0',
});

let pool: pg.Pool;
let queue: Queue;
let strict: ReturnType<typeof createApp>;
let open: ReturnType<typeof createApp>;

// A receiver we control: records requests, replies with `status`.
let recv: http.Server;
let recvUrl: string;
let received: { headers: http.IncomingHttpHeaders; body: string; method?: string }[] = [];
let recvStatus = 200;

beforeAll(async () => {
  pool = new pg.Pool({ connectionString: DATABASE_URL, max: 10 });
  await migrate(pool);
  queue = createQueue({ db: pool, backoff: { baseMs: 30, maxMs: 60, jitter: false } });
  await queue.migrate();
  strict = createApp(pool, cfg('0'));
  open = createApp(pool, cfg('1'));
  recv = http.createServer((req, res) => {
    let body = '';
    req.on('data', (d) => (body += d));
    req.on('end', () => {
      received.push({ headers: req.headers, body, method: req.method });
      res.writeHead(recvStatus).end('ok');
    });
  });
  await new Promise<void>((r) => recv.listen(0, '127.0.0.1', r));
  recvUrl = `http://127.0.0.1:${(recv.address() as AddressInfo).port}/hook`;
});
afterAll(async () => {
  recv.closeAllConnections();
  recv.close();
  await pool.end();
});
beforeEach(async () => {
  await pool.query('truncate api_keys, jobq_jobs restart identity cascade');
  received = [];
  recvStatus = 200;
});

type App = typeof strict;
const j = (body: unknown) => JSON.stringify(body);
async function mint(app: App, plan = 'pro') {
  const r = await app.request('/admin/keys', {
    method: 'POST',
    headers: { Authorization: `Bearer ${ADMIN}`, 'content-type': 'application/json' },
    body: j({ label: 'test', plan }),
  });
  expect(r.status).toBe(201);
  return (await r.json()) as { key: string; id: string };
}
const auth = (key: string) => ({
  Authorization: `Bearer ${key}`,
  'content-type': 'application/json',
});
const hookBody = (over: Record<string, unknown> = {}) => ({
  name: 'h',
  url: recvUrl,
  cron: '*/5 * * * *',
  body: '{"ping":true}',
  ...over,
});
async function create(app: App, key: string, over: Record<string, unknown> = {}) {
  return app.request('/v1/hooks', { method: 'POST', headers: auth(key), body: j(hookBody(over)) });
}
async function runWorker(allowPrivate: boolean): Promise<Worker> {
  return queue
    .work({
      queue: QUEUE,
      pollIntervalMs: 50,
      onError: () => undefined,
      handlers: { deliver: makeDeliverHandler(pool, { allowPrivate, timeoutMs: 2000 }) },
    })
    .start();
}
async function until<T>(fn: () => Promise<T | false>, ms = 8000): Promise<T> {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    const v = await fn();
    if (v) return v;
    await new Promise((r) => setTimeout(r, 50));
  }
  throw new Error('condition not met in time');
}
const later = () => new Date(Date.now() + 3600_000);

describe('smoke + auth', () => {
  it('health responds', async () => {
    expect((await strict.request('/health')).status).toBe(200);
  });
  it('requires an API key on /v1 and the admin token on /admin', async () => {
    expect((await strict.request('/v1/hooks')).status).toBe(401);
    expect((await strict.request('/v1/hooks', { headers: auth('ch_nope') })).status).toBe(401);
    expect((await strict.request('/admin/keys', { method: 'POST', body: '{}' })).status).toBe(401);
  });
  it('stores only key hashes and stops honouring revoked keys', async () => {
    const { key, id } = await mint(strict);
    const { rows } = await pool.query('select key_hash, key_prefix from api_keys');
    expect(JSON.stringify(rows)).not.toContain(key);
    const del = await strict.request(`/admin/keys/${id}`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${ADMIN}` },
    });
    expect(del.status).toBe(204);
    expect((await strict.request('/v1/hooks', { headers: auth(key) })).status).toBe(401);
  });
});

describe('hook validation', () => {
  it('creates a hook and returns the secret once', async () => {
    const { key } = await mint(strict);
    const r = await create(open, key);
    expect(r.status).toBe(201);
    const h = (await r.json()) as { id: string; secret: string; nextRunAt: string };
    expect(h.secret).toMatch(/^whsec_/);
    const got = await (await strict.request(`/v1/hooks/${h.id}`, { headers: auth(key) })).json();
    expect(got).not.toHaveProperty('secret');
    expect(new Date(h.nextRunAt).getTime()).toBeGreaterThan(Date.now());
  });
  it.each([
    ['http://127.0.0.1/x', 'private ip'],
    ['http://169.254.169.254/latest/meta-data', 'metadata'],
    ['http://[::1]:8080/', 'ipv6 loopback'],
    ['file:///etc/passwd', 'file scheme'],
    ['https://example.com:22/', 'bad port'],
    ['http://user:pw@example.com/', 'credentials'],
  ])('rejects SSRF target %s (%s) with 422', async (url) => {
    const { key } = await mint(strict);
    const r = await create(strict, key, { url });
    expect(r.status).toBe(422);
    expect(((await r.json()) as { error: { code: string } }).error.code).toBe('URL_NOT_ALLOWED');
  });
  it('rejects bad cron, bad timezone, reserved headers', async () => {
    const { key } = await mint(strict);
    const u = { url: 'https://example.com/hook' };
    const bad = await create(strict, key, { ...u, cron: 'nope' });
    expect(bad.status).toBe(422);
    expect(((await bad.json()) as { error: { code: string } }).error.code).toBe('INVALID_CRON');
    expect((await create(strict, key, { ...u, timezone: 'Mars/Base' })).status).toBe(400);
    expect((await create(strict, key, { ...u, headers: { Host: 'evil' } })).status).toBe(400);
    expect(
      (await create(strict, key, { ...u, headers: { 'X-CronHooks-Signature': 'x' } })).status,
    ).toBe(400);
    expect((await create(strict, key, { ...u, headers: { 'X-A': 'a\r\nB: c' } })).status).toBe(400);
  });
  it('enforces plan limits (free: 3 hooks, 15 min minimum interval)', async () => {
    const { key } = await mint(strict, 'free');
    const u = { url: 'https://example.com/hook' };
    const fast = await create(strict, key, { ...u, cron: '* * * * *' });
    expect(fast.status).toBe(422);
    expect(((await fast.json()) as { error: { code: string } }).error.code).toBe('PLAN_LIMIT');
    for (let i = 0; i < 3; i++)
      expect((await create(strict, key, { ...u, cron: '0 * * * *' })).status).toBe(201);
    expect((await create(strict, key, { ...u, cron: '0 * * * *' })).status).toBe(422);
  });
  it('the plan limit holds under concurrent creates', async () => {
    const { key } = await mint(strict, 'free');
    const rs = await Promise.all(
      Array.from({ length: 8 }, () =>
        create(strict, key, { url: 'https://example.com/h', cron: '0 * * * *' }),
      ),
    );
    expect(rs.filter((r) => r.status === 201)).toHaveLength(3);
  });
});

describe('ownership (IDOR)', () => {
  it('another customer gets 404 on every hook route', async () => {
    const a = await mint(open);
    const b = await mint(open);
    const h = (await (await create(open, a.key)).json()) as { id: string };
    const bh = auth(b.key);
    const checks = await Promise.all([
      open.request(`/v1/hooks/${h.id}`, { headers: bh }),
      open.request(`/v1/hooks/${h.id}`, { method: 'PATCH', headers: bh, body: j({ name: 'pwn' }) }),
      open.request(`/v1/hooks/${h.id}`, { method: 'DELETE', headers: bh }),
      open.request(`/v1/hooks/${h.id}/run`, { method: 'POST', headers: bh }),
      open.request(`/v1/hooks/${h.id}/deliveries`, { headers: bh }),
    ]);
    expect(checks.map((r) => r.status)).toEqual([404, 404, 404, 404, 404]);
    const list = (await (await open.request('/v1/hooks', { headers: bh })).json()) as {
      items: unknown[];
    };
    expect(list.items).toHaveLength(0);
    // still intact for the owner
    expect((await open.request(`/v1/hooks/${h.id}`, { headers: auth(a.key) })).status).toBe(200);
  });
  it('malformed ids give 404, not a database error', async () => {
    const { key } = await mint(open);
    expect((await open.request('/v1/hooks/not-a-uuid', { headers: auth(key) })).status).toBe(404);
  });
});

describe('pagination', () => {
  it('pages hooks with a cursor, newest first, no duplicates', async () => {
    const { key } = await mint(open);
    for (let i = 0; i < 5; i++) await create(open, key, { name: `h${i}` });
    const seen: string[] = [];
    let cursor: string | null = null;
    do {
      const url: string = `/v1/hooks?limit=2${cursor ? `&cursor=${cursor}` : ''}`;
      const page = (await (await open.request(url, { headers: auth(key) })).json()) as {
        items: { name: string }[];
        nextCursor: string | null;
      };
      seen.push(...page.items.map((i) => i.name));
      cursor = page.nextCursor;
    } while (cursor);
    expect(seen).toEqual(['h4', 'h3', 'h2', 'h1', 'h0']);
    expect((await open.request('/v1/hooks?limit=500', { headers: auth(key) })).status).toBe(400);
  });
});

describe('scheduler + delivery (real Postgres, real HTTP)', () => {
  it('fires a due hook once, signs the request, and records the delivery', async () => {
    const { key } = await mint(open);
    const h = (await (await create(open, key)).json()) as { id: string; secret: string };
    // two schedulers racing must still enqueue exactly one job
    const [a, b] = await Promise.all([schedulerTick(pool, later()), schedulerTick(pool, later())]);
    expect(a + b).toBe(1);
    const worker = await runWorker(true);
    try {
      await until(async () => received.length > 0);
    } finally {
      await worker.stop(2000);
    }
    const req = received[0]!;
    expect(req.method).toBe('POST');
    expect(req.body).toBe('{"ping":true}');
    const ts = Number(req.headers['x-cronhooks-timestamp']);
    expect(req.headers['x-cronhooks-signature']).toBe(sign(h.secret, ts, req.body));
    expect(req.headers['x-cronhooks-hook-id']).toBe(h.id);
    const d = (await (
      await open.request(`/v1/hooks/${h.id}/deliveries`, { headers: auth(key) })
    ).json()) as {
      items: { ok: boolean; statusCode: number; attempt: number }[];
    };
    expect(d.items).toHaveLength(1);
    expect(d.items[0]).toMatchObject({ ok: true, statusCode: 200, attempt: 1 });
    // it was rescheduled into the future, so an immediate second tick does nothing
    expect(await schedulerTick(pool, new Date())).toBe(0);
  });
  it('fires missed runs once, not once per missed slot', async () => {
    const { key } = await mint(open);
    await create(open, key, { cron: '*/5 * * * *' });
    const farFuture = new Date(Date.now() + 5 * 24 * 3600_000);
    expect(await schedulerTick(pool, farFuture)).toBe(1);
    expect(await schedulerTick(pool, farFuture)).toBe(0);
    expect(await queue.stats(QUEUE)).toMatchObject({ pending: 1 });
  });
  it('skips disabled hooks', async () => {
    const { key } = await mint(open);
    await create(open, key, { enabled: false });
    expect(await schedulerTick(pool, later())).toBe(0);
  });
  it('retries a failing endpoint 3 times with every attempt recorded, then marks the job dead', async () => {
    recvStatus = 500;
    const { key } = await mint(open);
    const h = (await (await create(open, key)).json()) as { id: string };
    await schedulerTick(pool, later());
    const worker = await runWorker(true);
    try {
      await until(async () => (await queue.stats(QUEUE)).dead === 1);
    } finally {
      await worker.stop(2000);
    }
    const d = (await (
      await open.request(`/v1/hooks/${h.id}/deliveries`, { headers: auth(key) })
    ).json()) as {
      items: { ok: boolean; statusCode: number; attempt: number; error: string }[];
    };
    expect(d.items.map((i) => i.attempt)).toEqual([3, 2, 1]);
    expect(d.items.every((i) => !i.ok && i.statusCode === 500 && i.error === 'HTTP 500')).toBe(
      true,
    );
    expect(received).toHaveLength(3);
  });
  it('a hook created before a policy change still cannot hit private hosts at delivery time', async () => {
    const { key } = await mint(open);
    const h = (await (await create(open, key)).json()) as { id: string };
    await schedulerTick(pool, later());
    const worker = await runWorker(false); // strict worker
    try {
      await until(async () => (await queue.stats(QUEUE)).dead === 1);
    } finally {
      await worker.stop(2000);
    }
    expect(received).toHaveLength(0);
    const { rows } = await pool.query('select error from deliveries where hook_id = $1', [h.id]);
    expect(rows[0].error).toMatch(/not allowed|public IP|non-public/);
  });
  it('manual run returns 202, delivers once, and is rate limited per plan', async () => {
    const { key } = await mint(open, 'free');
    const h = (await (await create(open, key, { cron: '0 * * * *' })).json()) as { id: string };
    const r = await open.request(`/v1/hooks/${h.id}/run`, { method: 'POST', headers: auth(key) });
    expect(r.status).toBe(202);
    const worker = await runWorker(true);
    try {
      await until(async () => received.length === 1);
    } finally {
      await worker.stop(2000);
    }
    for (let i = 0; i < 9; i++)
      await open.request(`/v1/hooks/${h.id}/run`, { method: 'POST', headers: auth(key) });
    const over = await open.request(`/v1/hooks/${h.id}/run`, {
      method: 'POST',
      headers: auth(key),
    });
    expect(over.status).toBe(429);
  });
  it('deleting a hook removes its deliveries', async () => {
    const { key } = await mint(open);
    const h = (await (await create(open, key)).json()) as { id: string };
    await pool.query('insert into deliveries (hook_id, attempt, ok) values ($1, 1, true)', [h.id]);
    expect(
      (await open.request(`/v1/hooks/${h.id}`, { method: 'DELETE', headers: auth(key) })).status,
    ).toBe(204);
    const { rows } = await pool.query('select 1 from deliveries where hook_id = $1', [h.id]);
    expect(rows).toHaveLength(0);
  });
});
