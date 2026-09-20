import { serve } from '@hono/node-server';
import pg from 'pg';
import { createQueue } from 'pg-jobq';
import { createApp } from './app.js';
import { loadConfig } from './config.js';
import { migrate } from './db.js';
import { QUEUE, makeDeliverHandler } from './deliver.js';
import { prune, schedulerTick } from './scheduler.js';

try {
  process.loadEnvFile();
} catch {
  // No .env file: rely on the real environment.
}
const config = loadConfig();
const pool = new pg.Pool({ connectionString: config.DATABASE_URL, max: 10 });
await migrate(pool);
// Webhook retries: 30s, 60s (capped at 10 min) rather than pg-jobq's 1s default.
const queue = createQueue({ db: pool, backoff: { baseMs: 30_000, maxMs: 600_000 } });
await queue.migrate();

const server = serve({ fetch: createApp(pool, config).fetch, port: config.PORT }, (i) =>
  console.log(`cron-hooks listening on :${i.port}`),
);

let timers: NodeJS.Timeout[] = [];
let worker: ReturnType<typeof queue.work> | undefined;
if (config.RUN_WORKER === '1') {
  worker = queue
    .work({
      queue: QUEUE,
      concurrency: 10,
      handlers: {
        deliver: makeDeliverHandler(pool, { allowPrivate: config.ALLOW_PRIVATE_TARGETS === '1' }),
      },
    })
    .start();
  const tick = () => schedulerTick(pool).catch((e) => console.error('scheduler tick failed', e));
  timers = [
    setInterval(tick, 5_000),
    setInterval(() => prune(pool).catch((e) => console.error('prune failed', e)), 3600_000),
  ];
  void tick();
}

async function shutdown() {
  timers.forEach(clearInterval);
  server.close();
  await worker?.stop(10_000);
  await pool.end();
  process.exit(0);
}
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
