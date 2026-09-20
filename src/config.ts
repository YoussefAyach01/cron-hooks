import { z } from 'zod';

const schema = z.object({
  PORT: z.coerce.number().int().min(1).max(65535).default(3340),
  DATABASE_URL: z.string().min(1),
  ADMIN_TOKEN: z.string().min(16, 'ADMIN_TOKEN must be at least 16 chars'),
  ALLOW_PRIVATE_TARGETS: z.enum(['0', '1']).default('0'),
  RUN_WORKER: z.enum(['0', '1']).default('1'),
});
export type Config = z.infer<typeof schema>;
export const loadConfig = (env: NodeJS.ProcessEnv = process.env): Config => schema.parse(env);

export const PLANS = {
  free: { maxHooks: 3, minIntervalMinutes: 15, manualRunsPerHour: 10 },
  pro: { maxHooks: 100, minIntervalMinutes: 1, manualRunsPerHour: 120 },
} as const;
export type Plan = keyof typeof PLANS;
