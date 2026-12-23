# Parivahan Scrappers — Certificate Management System

Independent vehicle scrapping certificate issuance, cryptographic registry, official A4 PDF generation, and public QR verification platform backed exclusively by **Supabase PostgreSQL**.

## Core Capabilities

- **Two-Tier Access Control**:
  - **Certificate Maker (`pscrappers`)**: Creates new certificates and views only the latest five active certificates. Blocked server-side (`403`) from the full registry, analytics, audit logs, backups, and settings.
  - **Main Core Admin**: Separate unlock password granting access to the complete searchable certificate registry, dashboard statistics, protected edits/cancellations/restorations/deletions, audit logs, checksum-verified backups, and settings.
- **Official A4 Certificate PDF & QR Verification**: Generates single-page A4 portrait PDFs with per-certificate SHA-256 canonical hashes (v2 with v1 compatibility), unique QR verification URLs, and privacy-masked public verification (`/verify`).
- **Fresh Supabase PostgreSQL Architecture**: Server-only `service_role` connection via `SupabaseStore`, UUID primary keys, atomic PostgreSQL sequences (`PS/YY/R1000001+`, `SR/YY/R1000001+`, `REG-C100001+`, `SR-REG-100001+`), strict default-deny Row Level Security (RLS) on all 15 tables, permanent number reservation, and fail-closed production guards (no in-memory fallback when `REQUIRE_SUPABASE=true` or in production).

## Local Development & Verification

```bash
npm install
npm run dev
```

Verification & maintenance commands:

```bash
npm run build
npx tsc --noEmit
npm run test:security
npx tsx scripts/audit-integrity-tests.ts
npm run scan:predeploy
npm run test:supabase
npm run hash:password
npm run rotate:maker-password
```

## Production Setup

See [`DEPLOYMENT_GUIDE.md`](./DEPLOYMENT_GUIDE.md) for creating a brand-new Supabase project, running [`supabase/migrations/001_initial_schema.sql`](./supabase/migrations/001_initial_schema.sql), and configuring the required server-only environment variables (`SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`, `SUPABASE_DB_SCHEMA=public`, `REQUIRE_SUPABASE=true`, `ADMIN_USERNAME=pscrappers`, `ADMIN_PASSWORD`, `MAIN_ADMIN_PASSWORD`, `ADMIN_PROTECTED_PASSWORD`, `ADMIN_DELETE_PASSWORD`, `ADMIN_SESSION_SECRET`, `CRON_SECRET`, `PUBLIC_APP_URL`, `SCRAP_ROUTE_PIN`).
