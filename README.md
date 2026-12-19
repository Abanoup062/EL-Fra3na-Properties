# EL Fra3na Properties

A full-stack real-estate website (Arabic) for listing, browsing, and managing properties for sale and rent, with an owner account and an admin area.

![Node](https://img.shields.io/badge/Node.js-22-339933?logo=node.js&logoColor=white)
![Postgres](https://img.shields.io/badge/PostgreSQL-Supabase-336791?logo=postgresql&logoColor=white)
![Vercel](https://img.shields.io/badge/Vercel-serverless-000000?logo=vercel&logoColor=white)

## Stack

- **Backend:** `server.js`, Node 22, `node:http` plus `pg`. One dependency: `pg`.
- **Database:** PostgreSQL (Supabase). Users, sessions, the document, snapshots, audit and the login rate limit all live in the database. Nothing is written to disk.
- **Frontend:** `public/index.html` (a single static page), served by the same handler.
- **Deploy:** one Vercel Node function (`api/index.js`) that serves `/api/*`, `/healthz` and the static files; `vercel.json` does the routing. Plain `node server.js` also works anywhere with Node 22 and a Postgres URL.

## Run locally

```bash
npm install
export DATABASE_URL='postgresql://postgres.<ref>:<password>@aws-0-eu-central-1.pooler.supabase.com:6543/postgres?sslmode=require'
export SETUP_CODE='choose-a-code'      # optional; if unset one is generated and printed once
node server.js
# open http://localhost:3000
```

On first run (empty `users` table) the site asks for the setup code. It comes from `SETUP_CODE`, or from the
log line printed at startup. It is never written to a file, and it stops being accepted once an owner exists.

## Environment variables

| Variable | Required | Meaning |
| --- | --- | --- |
| `DATABASE_URL` | yes | Postgres connection string. Use the Supabase **transaction pooler**, port **6543**, with `sslmode=require`, user `postgres.<project-ref>`. |
| `COOKIE_SECURE` | recommended | `1` on any HTTPS deployment: sets `Secure` on the session cookie and sends HSTS. `0` only for plain-HTTP local runs. |
| `TRUST_PROXY` | recommended | `1` behind Vercel/Railway/Render/Caddy: takes the client IP from `x-forwarded-for` and the scheme from `x-forwarded-proto`. |
| `SETUP_CODE` | optional | First-run owner setup code. If unset, one is generated and logged once at startup. |
| `PORT` | optional | Local listen port, default `3000`. Ignored on Vercel. |
| `DATABASE_SSL` | optional | `0` disables SSL (local Postgres only). |
| `PG_POOL_MAX` | optional | Connections per instance, default `1`, which is what a transaction pooler wants. |
| `MAINTENANCE_MINUTES` | optional | How often a request may run the lazy cleanup, default `10`. |

## Deploy to Vercel

1. Push the folder to a repo, import it in Vercel. Framework preset: **Other**, no build command.
2. Set `DATABASE_URL`, `COOKIE_SECURE=1`, `TRUST_PROXY=1` and (optionally) `SETUP_CODE` in Project Settings > Environment Variables.
3. Deploy. `vercel.json` rewrites every path to `api/index.js` and includes `public/**` in the function bundle.
4. Open the site, enter the setup code from the log, create the owner account.

The Supabase tables must exist before the first request. `schema.sql` has the definitions; the five app tables
already exist in the target project. The one table the app creates for itself is `ratelimit`.

## Tests

```bash
DATABASE_URL=... SETUP_CODE=test-setup-code-1 node test/e2e.js --seed /path/to/backup.json
```

It starts the server, walks setup/login/state/conflict/password/users/roles/history/audit/backup/logout, checks
the login rate limit, seeds the `doc` table from a backup JSON and reads it back through `/api/state`, then
removes its own test rows. `--keep` leaves them in place.

## What is in here

- `server.js` — the whole backend: routing, auth, the versioned document, snapshots, audit, static files.
- `api/index.js` — Vercel entry point, re-exports the handler.
- `vercel.json` — routing and the `public/**` bundle include.
- `schema.sql` — table definitions for reference.
- `public/index.html` — the application page.
- `archive/` — earlier page versions, kept out of the deployed bundle.
- `test/e2e.js` — the end-to-end test.
