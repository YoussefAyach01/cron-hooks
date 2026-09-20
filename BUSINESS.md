# BUSINESS: cron-hooks

**Buyer:** developers on serverless hosts (Vercel/Netlify/Cloudflare) who lack reliable cron; indie SaaS founders; agencies running scheduled jobs (reports, cache warmers, reminders) for clients.
**Problem:** Vercel cron is limited on free tiers, GitHub Actions cron is imprecise, running a VPS for one nightly call is overkill. They need "call this URL at 03:00 Casablanca time, retry if it fails, show me the log."

## Pricing

| Plan                                                                                    | Hooks | Min interval | MAD | USD |
| --------------------------------------------------------------------------------------- | ----- | ------------ | --- | --- |
| Free                                                                                    | 3     | 15 min       | 0   | 0   |
| Pro                                                                                     | 100   | 1 min        | 89  | 9   |
| Later: Team plan with longer log retention and alerting (email/Telegram on 3 failures). |

## First 5 customers

1. Answer "how do I run cron on Vercel/Netlify free" questions on Stack Overflow, Reddit r/nextjs, and dev.to; link a copy-paste example.
2. Reach out to the Moroccan freelancer/agency circle (LinkedIn, Facebook dev groups) building sites with scheduled tasks; offer free Pro for feedback.
3. Publish a Show HN / Product Hunt style post around "signed, retried, logged cron for webhooks" plus a small open-source receiver-verification snippet.

## Accounts needed to go live

Managed Postgres, Node host (Fly/Railway/VPS), domain, payment provider (Paddle/LemonSqueezy likely easier than Stripe from Morocco), transactional email (Resend) if you add failure alerts. Keys are issued manually today.

## Honest limits

- Competitors exist (cron-job.org is free, EasyCron, Upstash QStash). Win on developer UX, signing and timezone support, not price.
- No dashboard, signup, billing or alerts yet: this is a working engine plus API.
- Fetching customer URLs is an abuse surface; SSRF defences are in place and tested, but run it isolated (no internal network access, egress-restricted container) as defence in depth.
