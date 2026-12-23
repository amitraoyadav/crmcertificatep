# Parivahan Scrappers — Independent Production Deployment Guide

This application has **zero dependency on Firebase/Firestore** and **zero historical certificate data**. It uses a **brand-new, empty Supabase PostgreSQL database** as its ONLY production database, with Row Level Security (RLS) enforced across all tables and all privileged access restricted strictly to the server-side `service_role` key.

---

## 1. Create a Fresh Supabase Project & Apply the SQL Migration

1. Open the [Supabase Dashboard](https://supabase.com/dashboard) and create a **brand-new Supabase project** (do not connect to or import any previous Firebase/Firestore records or backups).
2. Open **SQL Editor -> New query** in your new Supabase project.
3. Paste the full contents of [`supabase/migrations/001_initial_schema.sql`](./supabase/migrations/001_initial_schema.sql) and run it once.
   - Creates `pgcrypto`, 4 sequential PostgreSQL sequences (`PS/YY/R1000001+`, `SR/YY/R1000001+`, `REG-C100001+`, `SR-REG-100001+`), and all 15 relational tables (`certificates` with UUID primary key plus `certificate_versions`, `reserved_certificate_numbers`, `reserved_scrapping_numbers`, `vehicle_registration_registry`, `idempotency_keys`, `admins`, `auth_sessions`, `auth_rate_limits`, `settings`, `audit_logs`, `database_backups`, `database_backup_chunks`, `drive_sync_logs`, `system_errors`).
   - Enables and forces **Row Level Security (RLS)** on every table and revokes all access from `PUBLIC`, `anon`, and `authenticated` (default-deny). Only `service_role` on the backend can read or write.
   - Installs 6 atomic `SECURITY DEFINER` RPC functions (`peek_next_certificate_numbers`, `allocate_next_certificate_numbers`, `create_credentials_if_absent`, `create_certificate_atomic`, `permanently_delete_certificate_tx`, `restore_backup_atomic`).
4. Go to **Project Settings -> API** and copy:
   - **Project URL** (`https://<project-ref>.supabase.co`) -> `SUPABASE_URL`
   - **service_role / secret key** -> `SUPABASE_SERVICE_ROLE_KEY`

> **CRITICAL SECURITY RULE:** Never expose `SUPABASE_SERVICE_ROLE_KEY` in frontend code, `VITE_*` variables, browser storage, public API responses, logs, screenshots, or Git commits. It must be configured strictly as a server-only environment variable.

---

## 2. Verify Read-Only Supabase Connection Before Deploying (Zero Writes)

Before deploying to production, verify connectivity, RLS schema readiness, and that the database starts completely empty without writing any records:

```bash
SUPABASE_URL="https://<project-ref>.supabase.co" \
SUPABASE_SERVICE_ROLE_KEY="<your-server-only-service-role-key>" \
SUPABASE_DB_SCHEMA="public" \
REQUIRE_SUPABASE="true" \
npm run test:supabase
```

---

## 3. Run Local Security, Integrity & Build Checks

```bash
npm run scan:predeploy
npm run lint
npm run build
npm run test:security
npx tsx scripts/audit-integrity-tests.ts
```

---

## 4. Configure Production Environment Variables

Add the following **server-side** environment variables in your hosting platform (e.g., Vercel, Cloud Run, or self-hosted Node.js):

| Variable | Description |
| --- | --- |
| `SUPABASE_URL` | Your new Supabase project HTTPS URL (`https://<project-ref>.supabase.co`) |
| `SUPABASE_SERVICE_ROLE_KEY` | **Server-only** Supabase `service_role` (or `sb_secret_...`) key. Never prefix with `VITE_`. |
| `SUPABASE_DB_SCHEMA` | PostgreSQL schema name (defaults to `public`) |
| `REQUIRE_SUPABASE` | Set to `true` in production and staging to fail closed if Supabase credentials are missing |
| `ADMIN_USERNAME` | Certificate Maker login username (set to `pscrappers`) |
| `ADMIN_PASSWORD` | Private Maker password (plain or salted `scrypt$...` hash via `npm run hash:password`) |
| `MAIN_ADMIN_PASSWORD` | Separate Main Core Admin unlock password (plain or salted `scrypt$...` hash) |
| `ADMIN_PROTECTED_PASSWORD` | Separate password for protected edits, cancellations, and restores (or `scrypt$...` hash) |
| `ADMIN_DELETE_PASSWORD` | Separate password for protected soft/permanent deletion (or `scrypt$...` hash) |
| `ADMIN_SESSION_SECRET` | High-entropy random 64-char hex string (`openssl rand -hex 32`) |
| `CRON_SECRET` | Random secret authorizing daily backup cron (`/api/cron/backup`) |
| `PUBLIC_APP_URL` | Your production HTTPS origin URL used in generated QR verification links |
| `SCRAP_ROUTE_PIN` | Private server-side PIN required to unlock Scrap Route certificate issuance (plain or salted `scrypt$...` hash) |
| `GOOGLE_DRIVE_FOLDER_ID` | *(Optional)* Dedicated Google Drive folder ID for background PDF/JSON archival |
| `GOOGLE_DRIVE_CLIENT_EMAIL` | *(Optional)* Service account email with access to the Drive folder |
| `GOOGLE_DRIVE_PRIVATE_KEY` | *(Optional)* Service account private key for Drive sync |

> **Security Tip:** Run `npm run hash:password` locally to pre-hash passwords with salted `scrypt` before configuring environment variables. Once `admins` (`id = 'primary_credentials'`) exists in Supabase PostgreSQL, the database is the single authoritative source for Maker, Main Core Admin, and Protected Action passwords (subsequent edits to `ADMIN_PASSWORD` / `MAIN_ADMIN_PASSWORD` are ignored; rotate via **Main Core Admin -> Settings -> Password Rotation** or `npm run recover:auth`). `SCRAP_ROUTE_PIN` is read from server environment variables on every deployment.

---

## 5. Production Fail-Closed Safety Guard

When `REQUIRE_SUPABASE=true`, `NODE_ENV=production`, `VERCEL=1`, or a non-dev Cloud Run service is active, the backend **strictly refuses to fall back to in-memory storage** if `SUPABASE_URL` or `SUPABASE_SERVICE_ROLE_KEY` is missing, returning HTTP `503` (`supabase_unconfigured`).

After configuring your fresh Supabase project and restarting/deploying, verify:
- `GET /api/health` returns `"storageMode": "supabase"` and `"databaseConnected": true`
- Total certificates starts at `0`
- Maker login opens the Make Certificate form with latest-5 visibility only
- Main Core Admin unlock opens the full registry
- Public `/verify?certificateNumber=...` works without login and masks sensitive PII
