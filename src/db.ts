import pg from 'pg';

export type Pool = pg.Pool;

const MIGRATIONS: string[] = [
  `create table api_keys (
     id uuid primary key default gen_random_uuid(),
     key_hash text not null unique,
     key_prefix text not null,
     label text not null,
     plan text not null check (plan in ('free','pro')),
     revoked_at timestamptz,
     created_at timestamptz not null default now()
   );
   create table hooks (
     id uuid primary key default gen_random_uuid(),
     api_key_id uuid not null references api_keys(id) on delete cascade,
     name text not null,
     url text not null,
     method text not null default 'POST' check (method in ('GET','POST','PUT','PATCH','DELETE')),
     headers jsonb not null default '{}',
     body text,
     cron text not null,
     timezone text not null default 'UTC',
     secret text not null,
     enabled boolean not null default true,
     next_run_at timestamptz not null,
     created_at timestamptz not null default now(),
     updated_at timestamptz not null default now()
   );
   create index hooks_owner_idx on hooks (api_key_id, created_at desc, id);
   create index hooks_due_idx on hooks (next_run_at) where enabled;
   create table deliveries (
     id bigserial primary key,
     hook_id uuid not null references hooks(id) on delete cascade,
     attempt int not null,
     ok boolean not null,
     status_code int,
     error text,
     response_snippet text,
     duration_ms int,
     created_at timestamptz not null default now()
   );
   create index deliveries_hook_idx on deliveries (hook_id, id desc);
   create index deliveries_created_idx on deliveries (created_at);
   create table manual_runs (
     api_key_id uuid not null references api_keys(id) on delete cascade,
     created_at timestamptz not null default now()
   );
   create index manual_runs_idx on manual_runs (api_key_id, created_at);`,
];

/** Ordered, append-only migrations tracked in schema_migrations. Serialised with an advisory lock. */
export async function migrate(pool: Pool): Promise<void> {
  const c = await pool.connect();
  try {
    await c.query('select pg_advisory_lock(727001)');
    await c.query(
      'create table if not exists schema_migrations (version int primary key, applied_at timestamptz not null default now())',
    );
    const { rows } = await c.query<{ version: number }>('select version from schema_migrations');
    const applied = new Set(rows.map((r) => r.version));
    for (const [i, sql] of MIGRATIONS.entries()) {
      const v = i + 1;
      if (applied.has(v)) continue;
      await c.query('begin');
      try {
        await c.query(sql);
        await c.query('insert into schema_migrations (version) values ($1)', [v]);
        await c.query('commit');
      } catch (e) {
        await c.query('rollback');
        throw e;
      }
    }
  } finally {
    await c.query('select pg_advisory_unlock(727001)').catch(() => undefined);
    c.release();
  }
}
