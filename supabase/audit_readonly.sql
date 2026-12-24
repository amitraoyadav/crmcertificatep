-- =============================================================================
-- SCRAP ROOT / Parivahan Scrappers — Read-Only Production Integrity Audit SQL
-- Target: Supabase PostgreSQL (rhgfmdglxzqyedcjtmob / schema: public)
--
-- STRICTLY READ-ONLY: Contains SELECT queries only.
-- Zero inserts, updates, deletes, truncates, DDL, or sequence consumptions.
-- Save each output snapshot with date to compare against future baselines.
-- =============================================================================

-- 1. Row counts across every base table in public schema
SELECT
  table_name,
  (xpath('/row/cnt/text()', query_to_xml(format('SELECT count(*) AS cnt FROM public.%I', table_name), false, true, '')))[1]::text::int AS row_count
FROM information_schema.tables
WHERE table_schema = 'public'
  AND table_type = 'BASE TABLE'
ORDER BY table_name;

-- 2. Certificate counts by brand and status
SELECT
  COALESCE(brand, 'parivahan') AS brand,
  status,
  count(*) AS cert_count,
  min(created_at) AS earliest_created_at,
  max(created_at) AS latest_created_at
FROM public.certificates
GROUP BY COALESCE(brand, 'parivahan'), status
ORDER BY brand, status;

-- 3. Certificate number uniqueness check (expected: 0 rows)
SELECT certificate_number, count(*) AS dup_count
FROM public.certificates
GROUP BY certificate_number
HAVING count(*) > 1;

-- 4. Certificate UUID uniqueness check (expected: 0 rows)
SELECT id, count(*) AS dup_count
FROM public.certificates
GROUP BY id
HAVING count(*) > 1;

-- 5. QR token uniqueness check (expected: 0 rows)
SELECT qr_token, count(*) AS dup_count
FROM public.certificates
WHERE qr_token IS NOT NULL AND btrim(qr_token) <> ''
GROUP BY qr_token
HAVING count(*) > 1;

-- 6. Sequence status (compare last_value >= max issued numeric suffix)
SELECT
  sequencename AS sequence_name,
  last_value,
  is_called
FROM pg_sequences
WHERE schemaname = 'public'
ORDER BY sequencename;

-- 7. Indexes present in public schema
SELECT
  tablename,
  indexname,
  indexdef
FROM pg_indexes
WHERE schemaname = 'public'
ORDER BY tablename, indexname;

-- 8. Row Level Security enabled & forced status on all public tables (expected: true / true)
SELECT
  c.relname AS table_name,
  c.relrowsecurity AS rls_enabled,
  c.relforcerowsecurity AS rls_forced
FROM pg_class c
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'public'
  AND c.relkind = 'r'
ORDER BY c.relname;

-- 9. Table grants to anon / authenticated / PUBLIC (expected: 0 rows)
SELECT
  table_name,
  grantee,
  privilege_type
FROM information_schema.role_table_grants
WHERE table_schema = 'public'
  AND grantee IN ('anon', 'authenticated', 'PUBLIC')
ORDER BY table_name, grantee, privilege_type;

-- 10. Primary key, unique, foreign key, and check constraints
SELECT
  tc.table_name,
  tc.constraint_name,
  tc.constraint_type
FROM information_schema.table_constraints tc
WHERE tc.table_schema = 'public'
ORDER BY tc.table_name, tc.constraint_type, tc.constraint_name;

-- 11. Scrapping registration number uniqueness check (expected: 0 rows)
SELECT scrapping_reg_number, count(*) AS dup_count
FROM public.certificates
GROUP BY scrapping_reg_number
HAVING count(*) > 1;

-- 12. Cross-table ledger reconciliation counts (read-only)
SELECT
  (SELECT count(*) FROM public.certificates) AS certificates_count,
  (SELECT count(*) FROM public.reserved_certificate_numbers) AS reserved_cert_count,
  (SELECT count(*) FROM public.reserved_scrapping_numbers) AS reserved_reg_count,
  (SELECT count(*) FROM public.vehicle_registration_registry) AS vehicle_reg_registry_count,
  (SELECT count(*) FROM public.certificate_versions) AS certificate_versions_count,
  (SELECT count(*) FROM public.audit_logs) AS audit_logs_count;
