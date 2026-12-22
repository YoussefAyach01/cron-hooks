# cron-hooks

Scheduled webhooks as a service. Customers register a URL + cron expression; cron-hooks calls it on schedule with HMAC-signed requests, retries failures with backoff, and keeps a delivery log.

Built on [`pg-jobq`](https://github.com/YoussefAyach01/pg-jobq) (Postgres `SKIP LOCKED` queue, installed from GitHub: `github:YoussefAyach01/pg-jobq`). Node 22+, Hono, Zod, PostgreSQL, TypeScript strict. API only (no UI yet).

## How it works

`scheduler` (every 5 s): in ONE transaction, lock due hooks with `FOR UPDATE SKIP LOCKED`, enqueue a `deliver` job per hook, advance `next_run_at`. Safe with several instances; a crash cannot queue a run twice or drop it. Delivery itself is at-least-once, so receivers should be idempotent. Missed runs after downtime fire once.
`worker` (pg-jobq): runs `deliver` jobs, 3 attempts with jittered exponential backoff (a random delay of up to 30 s, then up to 60 s), one `deliveries` row per attempt (status, error, duration, response snippet).

## Run

```bash
cp .env.example .env         # set ADMIN_TOKEN; keep ALLOW_PRIVATE_TARGETS=0 unless testing against localhost
npm install
npm run db:up                # Postgres in docker on host port 3341
npm run dev                  # API + scheduler + worker on :3340
```

```bash
# operator mints a customer key (shown once, stored as SHA-256)
curl -X POST localhost:3340/admin/keys -H "Authorization: Bearer $ADMIN_TOKEN" -H 'content-type: application/json' -d '{"label":"acme","plan":"pro"}'

# customer
curl -X POST localhost:3340/v1/hooks -H "Authorization: Bearer $KEY" -H 'content-type: application/json' \
  -d '{"name":"nightly","url":"https://example.com/hook","cron":"0 3 * * *","timezone":"Africa/Casablanca","body":"{\"job\":\"nightly\"}"}'
```

Endpoints (all under `Authorization: Bearer <key>`): `POST/GET /v1/hooks`, `GET/PATCH/DELETE /v1/hooks/:id`, `POST /v1/hooks/:id/run` (202, queued), `GET /v1/hooks/:id/deliveries`. Lists use `?limit=&cursor=`. Errors: `{ "error": { "code", "message" } }`.

Plans (`src/config.ts`): free = 3 hooks, min 15 min interval; pro = 100 hooks, 1 min.

### Verifying signatures (receiver side)

Headers: `X-CronHooks-Timestamp`, `X-CronHooks-Signature = sha256=HMAC_SHA256(secret, "<timestamp>.<body>")`. Reject timestamps older than 5 minutes to stop replays.

## SSRF protection (`src/ssrf.ts`)

Only http/https, no URL credentials, ports 80/443/8080/8443, no private/loopback/link-local/metadata/CGNAT/multicast/reserved ranges (v4 and v6, IPv4-mapped included), numeric/hex/decimal IP tricks normalised by the URL parser. Hostnames are resolved by our own `lookup`, rejecting if ANY answer is non-public, and the socket dials that validated address (no second resolution, so no DNS rebinding). Redirects are never followed. 10 s hard timeout, response capped. The URL is checked at creation AND at delivery.

## Scripts

`npm run typecheck && npm run lint && npm test` (tests need `npm run db:up`; override with `TEST_DATABASE_URL`). `npm run db:down` removes the container and data.

## Deploy

Any Node host + managed Postgres (Neon, Supabase, Railway, Fly). Set `DATABASE_URL`, `ADMIN_TOKEN`, keep `ALLOW_PRIVATE_TARGETS=0`. Run one process with `RUN_WORKER=1`, or extra worker-only copies. Migrations run at boot. Put HTTPS in front.

## Known limits

No UI/signup/billing; no auto-pause for endpoints that fail for days; hook secrets are stored in plaintext (needed to sign); in-memory API rate limiter (per instance); schedule granularity is the 5 s scheduler tick; only Latin/JSON bodies tested.
