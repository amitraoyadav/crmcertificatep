# SCRAP ROOT / Parivahan Scrappers — Production Operations & Recovery Runbook

Target Database (DO NOT CHANGE):
- Project ref: `rhgfmdglxzqyedcjtmob`
- Supabase URL: `https://rhgfmdglxzqyedcjtmob.supabase.co`
- Schema: `public`

---

## 1. Mandatory Production Secrets Rollout (Zero-Lockout 2-Step)

1. Generate two independent secrets locally (never commit or share them):
   ```bash
   openssl rand -hex 32   # use as ADMIN_SESSION_SECRET (64 hex chars)
   openssl rand -hex 32   # use as CRON_SECRET
   ```
2. Set in server Secrets / hosting environment variables:
   - `SUPABASE_URL` = `https://rhgfmdglxzqyedcjtmob.supabase.co`
   - `SUPABASE_SERVICE_ROLE_KEY` = *(existing server-only key)*
   - `SUPABASE_DB_SCHEMA` = `public`
   - `REQUIRE_SUPABASE` = `true`
   - `ADMIN_SESSION_SECRET` = *(64-char hex from step 1)*
   - `CRON_SECRET` = *(separate secret from step 1)*
   - `PUBLIC_APP_URL` = `https://<your-production-domain>` *(no trailing slash)*
3. Redeploy / restart and verify `GET /api/health` returns:
   - `storageMode: "supabase"`
   - `databaseConnected: true`
   - `sessionSecretConfigured: true`
   - `sessionSecretStrongHex64: true`
4. Enable strict fail-closed session secret enforcement:
   - Set `REQUIRE_STRICT_SESSION_SECRET=true` in Secrets and restart/redeploy.
   - This permanently disables all session-secret fallbacks. Missing or invalid `ADMIN_SESSION_SECRET` will fail closed with HTTP `503` (`SESSION_SECRET_INVALID_OR_MISSING`).

Optional:
- `SCRAP_ROUTE_PIN` or `SCRAP_ROUTE_PIN_HASH` (scrypt)
- `GOOGLE_DRIVE_CLIENT_EMAIL`, `GOOGLE_DRIVE_PRIVATE_KEY`, `GOOGLE_DRIVE_FOLDER_ID`

---

## 2. Scheduled Daily Backup Setup

No built-in cron daemon runs inside this Node.js app process. Configure an external daily scheduler (e.g., GitHub Actions cron, Cloud Scheduler, or cron-job service):

- **Schedule:** Daily at `02:00 UTC` (`0 2 * * *`)
- **Method:** `POST`
- **URL:** `https://<your-production-domain>/api/cron/backup`
- **Header:** `Authorization: Bearer <CRON_SECRET>`
- **Expected Response:** HTTP `200` with `success: true`, verified `backup`, and `integrityAudit` summary.
- **Alert Rule:** Alert if HTTP status != `200` OR if Admin **Backups** tab shows `ALERT — FAILURE`, `STALE (> 48h)`, or `NO BACKUPS`.

Example `curl` verification (read-only/trigger only once `CRON_SECRET` is configured):
```bash
curl -fsS -X POST \
  -H "Authorization: Bearer $CRON_SECRET" \
  "https://<your-production-domain>/api/cron/backup"
```

---

## 3. Read-Only Production Row-Count & Sequence Audit SQL

Run in Supabase SQL Editor (`public` schema — zero writes, zero sequence consumption):

```sql
SELECT table_name,
       (xpath('/row/cnt/text()', query_to_xml(format('SELECT count(*) AS cnt FROM public.%I', table_name), false, true, '')))[1]::text::int AS row_count
FROM information_schema.tables
WHERE table_schema = 'public' AND table_type = 'BASE TABLE'
ORDER BY table_name;

SELECT sequence_name, last_value
FROM information_schema.sequences s
LEFT JOIN pg_sequences p
  ON p.schemaname = s.sequence_schema AND p.sequencename = s.sequence_name
WHERE s.sequence_schema = 'public'
ORDER BY sequence_name;
```

---

## 4. Incident & Recovery Playbooks

### A. Compromised Credentials or Session Secret Rotation
1. Rotate `ADMIN_SESSION_SECRET` with a fresh `openssl rand -hex 32` value.
2. Rotate Maker / Main Core Admin / Protected passwords via Admin **Settings** (which bumps `session_version` and invalidates all active tokens globally).
3. Restart/redeploy server and confirm old cookies receive HTTP `401`.
4. Review Admin **Audit Logs** (`Auth & Security` filter) for unexpected logins or lockouts.

### B. Accidental Certificate Deletion / Archive or Corrupted Record
1. **Archived (soft-deleted):** Use Main Core Admin **Restore** — original certificate number, UUID, QR token, and version history are preserved.
2. **Data corruption / mass incident:**
   - Open Admin **Backups**.
   - Select latest verified snapshot (SHA-256 confirmed).
   - Click **Verify in Staging** (restores strictly into an isolated ephemeral store and runs 6-dimension comparison against live data — zero writes to production).
   - Only after staging reports `SAFE FOR PRODUCTION RECOVERY`, perform **Restore** using `CONFIRM RESTORE` and the protected authorization password. An automatic safety backup is created before applying restore.

### C. Failed Deployment Rollback
1. Revert to the previous healthy release revision in your host (AI Studio / Cloud Run / Vercel).
2. No destructive migrations are executed on startup, so historical Supabase data remains untouched.
3. Verify `GET /api/health` returns `databaseConnected: true`, `storageMode: "supabase"`, and compare row counts against section 3 SQL.

### D. Supabase Outage / HTTP 503 / Rate Limit 429
- App fails closed (never switches to in-memory storage, never confirms certificate save without PostgreSQL read-back).
- Retrying failed form submissions reuses the same idempotency key so duplicate certificates are not created.
- Check Supabase status page and search server logs by `X-Request-Id` (`SERVER_ERROR` / `SYSTEM_DIAGNOSTIC` JSON lines).

---

## 5. Pre-Deployment & Post-Deployment Checklist

- [ ] `compile_applet` / `npm run build` passes
- [ ] `npm run lint` (`tsc --noEmit`) passes
- [ ] `npm run scan:predeploy` passes
- [ ] `npm run test:security` (30/30) and `npx tsx scripts/audit-integrity-tests.ts` (12/12) pass
- [ ] `bun audit` reports 0 vulnerabilities
- [ ] `GET /api/health` confirms `storageMode: "supabase"`, `databaseConnected: true`, `sessionSecretStrongHex64: true`
- [ ] `GET /api/cron/backup` rejects missing/invalid `CRON_SECRET` (`401` / `503`)
- [ ] Unauthenticated `/api/admin/*` returns `401`
- [ ] Public `/verify` returns clean JSON without staff notes or DB details
- [ ] Unknown `/api/*` returns JSON `404`
- [ ] Manual browser check of Login, Maker form, Duplicate RC warning, PDF download, QR scan on mobile, and Admin dashboard
