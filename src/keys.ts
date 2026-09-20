import { createHash, randomBytes } from 'node:crypto';
import type { Pool } from './db.js';
import type { Plan } from './config.js';

export interface ApiKey {
  id: string;
  label: string;
  plan: Plan;
}

/** 256-bit random keys: a plain SHA-256 is enough (nothing to brute-force). */
export const hashKey = (k: string) => createHash('sha256').update(k).digest('hex');

export async function createKey(pool: Pool, label: string, plan: Plan) {
  const key = `ch_${randomBytes(32).toString('base64url')}`;
  const { rows } = await pool.query<{ id: string }>(
    'insert into api_keys (key_hash, key_prefix, label, plan) values ($1,$2,$3,$4) returning id',
    [hashKey(key), key.slice(0, 7), label, plan],
  );
  return { key, id: rows[0]!.id, label, plan };
}

export async function findKey(pool: Pool, key: string): Promise<ApiKey | null> {
  const { rows } = await pool.query<ApiKey>(
    'select id, label, plan from api_keys where key_hash = $1 and revoked_at is null',
    [hashKey(key)],
  );
  return rows[0] ?? null;
}

export async function revokeKey(pool: Pool, id: string): Promise<boolean> {
  const r = await pool.query(
    'update api_keys set revoked_at = now() where id = $1 and revoked_at is null',
    [id],
  );
  return r.rowCount === 1;
}
