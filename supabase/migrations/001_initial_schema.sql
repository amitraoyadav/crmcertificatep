-- ============================================================================
-- Parivahan Scrappers Certificate CRM — Initial Supabase PostgreSQL Schema
-- Migration: 001_initial_schema.sql
--
-- Features:
--   • Fresh, empty relational schema (ZERO historical records imported)
--   • Collision-free sequential PostgreSQL sequences for certificate &
--     scrapping registration numbers under high concurrency
--   • UUID primary keys on certificates + UNIQUE constraints on
--     certificate_number, scrapping_reg_number, and qr_token
--   • Strict Row Level Security (RLS) enabled & default-deny on ALL tables
--     (zero anon/authenticated access; privileged access ONLY via server-side
--     SUPABASE_SERVICE_ROLE_KEY)
--   • Atomic PL/pgSQL RPC transactions (SECURITY DEFINER, service_role only)
--
-- Usage:
--   Paste and run once in Supabase Dashboard -> SQL Editor on a BRAND-NEW
--   empty Supabase project (or apply via Supabase CLI: supabase db push).
--   If using a custom schema other than `public`, replace `public.` below.
-- ============================================================================

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- ----------------------------------------------------------------------------
-- 1. Sequential Numbering Sequences (Strict, Atomic, Concurrent-Safe)
-- ----------------------------------------------------------------------------
CREATE SEQUENCE IF NOT EXISTS public.certificate_seq_parivahan
  AS BIGINT
  START WITH 1000001
  INCREMENT BY 1
  MINVALUE 1000001
  MAXVALUE 9999999
  NO CYCLE;

CREATE SEQUENCE IF NOT EXISTS public.certificate_seq_scrap_route
  AS BIGINT
  START WITH 1000001
  INCREMENT BY 1
  MINVALUE 1000001
  MAXVALUE 9999999
  NO CYCLE;

CREATE SEQUENCE IF NOT EXISTS public.scrapping_reg_seq_parivahan
  AS BIGINT
  START WITH 100001
  INCREMENT BY 1
  MINVALUE 100001
  MAXVALUE 999999
  NO CYCLE;

CREATE SEQUENCE IF NOT EXISTS public.scrapping_reg_seq_scrap_route
  AS BIGINT
  START WITH 100001
  INCREMENT BY 1
  MINVALUE 100001
  MAXVALUE 999999
  NO CYCLE;

-- ----------------------------------------------------------------------------
-- 2. Updated-At Trigger Helper
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.set_updated_at()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
  NEW.updated_at = NOW();
  RETURN NEW;
END;
$$;

-- ----------------------------------------------------------------------------
-- 3. Core Tables
-- ----------------------------------------------------------------------------

-- 3.1 Certificates (Primary Registry)
CREATE TABLE IF NOT EXISTS public.certificates (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  brand TEXT NOT NULL DEFAULT 'parivahan' CHECK (brand IN ('parivahan', 'scrap_route')),
  certificate_number TEXT NOT NULL UNIQUE,
  scrapping_reg_number TEXT NOT NULL UNIQUE,
  status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'CANCELLED', 'SOFT_DELETED')),
  version INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),

  -- Dates
  issue_date TEXT NOT NULL,
  handover_date TEXT NOT NULL,

  -- Owner Particulars
  owner_name TEXT NOT NULL,
  owner_address TEXT NOT NULL DEFAULT '',
  id_proof_type TEXT NOT NULL DEFAULT '',
  id_proof_number TEXT NOT NULL DEFAULT '',

  -- Vehicle Particulars
  rc_number TEXT NOT NULL,
  normalized_vehicle_reg_number TEXT NOT NULL,
  maker TEXT NOT NULL,
  vehicle_model TEXT NOT NULL,
  manufacturing_year INTEGER NOT NULL CHECK (manufacturing_year BETWEEN 1900 AND 2100),
  vehicle_type TEXT NOT NULL DEFAULT '',
  vehicle_condition TEXT NOT NULL DEFAULT '',
  city TEXT NOT NULL DEFAULT '',
  chassis_number TEXT NOT NULL,
  engine_number TEXT NOT NULL,
  unhide_chassis_engine BOOLEAN NOT NULL DEFAULT FALSE,
  rto_authority TEXT NOT NULL DEFAULT '',

  -- Scrapping Facility Particulars
  facility_name TEXT NOT NULL DEFAULT '',
  facility_rvsf_code TEXT NOT NULL DEFAULT '',
  facility_address TEXT NOT NULL DEFAULT '',
  remarks TEXT NOT NULL DEFAULT '',

  -- Cryptographic & Integrity Fields
  qr_token TEXT NOT NULL UNIQUE,
  hash_version INTEGER NOT NULL DEFAULT 2 CHECK (hash_version IN (1, 2)),
  certificate_hash TEXT NOT NULL,

  -- Immutable PDF Storage Metadata
  pdf_storage_path TEXT,
  pdf_versions JSONB NOT NULL DEFAULT '[]'::jsonb,

  -- Owner-Authorized Duplicate Registration Exception Metadata
  duplicate_override_of_certificate_id UUID,
  duplicate_override_of_certificate_number TEXT,
  duplicate_override_reason TEXT,
  duplicate_override_approved_by TEXT,
  duplicate_override_approved_at TIMESTAMPTZ,

  -- Lifecycle & Governance Metadata
  created_by TEXT NOT NULL,
  created_by_role TEXT NOT NULL CHECK (created_by_role IN ('maker', 'main_admin')),
  cancelled_at TIMESTAMPTZ,
  cancelled_by TEXT,
  cancel_reason TEXT,
  deleted_at TIMESTAMPTZ,
  deleted_by TEXT,
  delete_reason TEXT,
  original_record JSONB,
  version_history JSONB NOT NULL DEFAULT '[]'::jsonb,

  -- Optional Drive Backup Tracking
  drive_sync_status TEXT NOT NULL DEFAULT 'NOT_CONFIGURED'
    CHECK (drive_sync_status IN ('NOT_CONFIGURED', 'PENDING', 'SYNCED', 'FAILED')),
  drive_file_id TEXT,
  drive_synced_at TIMESTAMPTZ,
  drive_last_error TEXT,

  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_certificates_created_at_desc
  ON public.certificates (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_certificates_status_created_at
  ON public.certificates (status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_certificates_normalized_rc
  ON public.certificates (normalized_vehicle_reg_number);
CREATE INDEX IF NOT EXISTS idx_certificates_brand
  ON public.certificates (brand);
CREATE INDEX IF NOT EXISTS idx_certificates_owner_name_lower
  ON public.certificates (LOWER(owner_name));
CREATE INDEX IF NOT EXISTS idx_certificates_city_lower
  ON public.certificates (LOWER(city));

DROP TRIGGER IF EXISTS trg_certificates_updated_at ON public.certificates;
CREATE TRIGGER trg_certificates_updated_at
  BEFORE UPDATE ON public.certificates
  FOR EACH ROW
  EXECUTE FUNCTION public.set_updated_at();

-- 3.2 Append-Only Certificate Version History
CREATE TABLE IF NOT EXISTS public.certificate_versions (
  id TEXT PRIMARY KEY,
  certificate_id UUID NOT NULL,
  certificate_number TEXT NOT NULL,
  brand TEXT NOT NULL CHECK (brand IN ('parivahan', 'scrap_route')),
  version INTEGER NOT NULL CHECK (version >= 1),
  recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  actor TEXT NOT NULL,
  actor_role TEXT NOT NULL CHECK (actor_role IN ('maker', 'main_admin')),
  event TEXT NOT NULL CHECK (event IN ('ISSUED', 'MODIFIED', 'CANCELLED', 'ARCHIVED', 'RESTORED')),
  reason TEXT,
  changed_fields JSONB NOT NULL DEFAULT '[]'::jsonb,
  field_diffs JSONB,
  previous_canonical_hash TEXT,
  canonical_hash TEXT NOT NULL,
  pdf_storage_path TEXT,
  data JSONB NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_cert_versions_cert_id_ver
  ON public.certificate_versions (certificate_id, version DESC, recorded_at DESC);

-- 3.3 Permanent Certificate Number Reservation Ledger (Never Deleted)
CREATE TABLE IF NOT EXISTS public.reserved_certificate_numbers (
  certificate_number TEXT PRIMARY KEY,
  brand TEXT NOT NULL DEFAULT 'parivahan' CHECK (brand IN ('parivahan', 'scrap_route')),
  status TEXT NOT NULL DEFAULT 'ISSUED',
  reserved_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  issued_at TIMESTAMPTZ,
  certificate_id UUID NOT NULL
);

-- 3.4 Permanent Scrapping Registration Number Reservation Ledger (Never Deleted)
CREATE TABLE IF NOT EXISTS public.reserved_scrapping_numbers (
  scrapping_reg_number TEXT PRIMARY KEY,
  brand TEXT NOT NULL DEFAULT 'parivahan' CHECK (brand IN ('parivahan', 'scrap_route')),
  status TEXT NOT NULL DEFAULT 'ISSUED',
  reserved_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  issued_at TIMESTAMPTZ,
  certificate_id UUID NOT NULL
);

-- 3.5 Permanent Vehicle Registration Registry (RC Duplicate Protection)
CREATE TABLE IF NOT EXISTS public.vehicle_registration_registry (
  normalized_reg_number TEXT PRIMARY KEY,
  display_reg_number TEXT NOT NULL,
  certificate_id UUID NOT NULL,
  certificate_number TEXT NOT NULL,
  brand TEXT NOT NULL CHECK (brand IN ('parivahan', 'scrap_route')),
  owner_name TEXT NOT NULL,
  issue_date TEXT NOT NULL,
  registered_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  exception_certificate_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
  exception_history JSONB NOT NULL DEFAULT '[]'::jsonb
);

-- 3.6 Idempotency Keys (Payload-Bound Deduplication)
CREATE TABLE IF NOT EXISTS public.idempotency_keys (
  key TEXT PRIMARY KEY,
  certificate_id UUID NOT NULL,
  certificate_number TEXT NOT NULL,
  request_fingerprint TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 3.7 Admin & Maker Credentials (Single Authoritative Row: 'primary_credentials')
CREATE TABLE IF NOT EXISTS public.admins (
  id TEXT PRIMARY KEY CHECK (id = 'primary_credentials'),
  maker_username TEXT NOT NULL,
  maker_password_hash TEXT NOT NULL,
  main_admin_password_hash TEXT NOT NULL,
  protected_password_hash TEXT NOT NULL,
  delete_password_hash TEXT NOT NULL,
  session_version INTEGER NOT NULL DEFAULT 1,
  bootstrapped_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 3.8 Server-Side Sessions (Global Revocation & Scrap Route Unlock State)
CREATE TABLE IF NOT EXISTS public.auth_sessions (
  id TEXT PRIMARY KEY,
  username TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('maker', 'main_admin')),
  session_version INTEGER NOT NULL,
  issued_at BIGINT NOT NULL,
  expires_at BIGINT NOT NULL,
  remember_me BOOLEAN NOT NULL DEFAULT FALSE,
  scrap_route_authorized_until BIGINT,
  revoked BOOLEAN NOT NULL DEFAULT FALSE,
  revoked_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_auth_sessions_expires_at
  ON public.auth_sessions (expires_at);

-- 3.9 Shared Auth Rate Limits
CREATE TABLE IF NOT EXISTS public.auth_rate_limits (
  key_hash TEXT PRIMARY KEY,
  scope TEXT NOT NULL CHECK (scope IN ('maker', 'main_admin', 'scrap_route_pin')),
  failures JSONB NOT NULL DEFAULT '[]'::jsonb,
  locked_until BIGINT NOT NULL DEFAULT 0,
  soft_lock_cycles INTEGER NOT NULL DEFAULT 0,
  last_failure_at BIGINT NOT NULL DEFAULT 0,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_auth_rate_limits_scope
  ON public.auth_rate_limits (scope);

-- 3.10 Facility System Settings (Single Row: 'facility_settings')
CREATE TABLE IF NOT EXISTS public.settings (
  id TEXT PRIMARY KEY CHECK (id = 'facility_settings'),
  facility_name TEXT NOT NULL,
  facility_rvsf_code TEXT NOT NULL,
  facility_address TEXT NOT NULL,
  facility_phone TEXT NOT NULL DEFAULT '',
  facility_email TEXT NOT NULL DEFAULT '',
  authorized_signatory TEXT NOT NULL,
  signatory_designation TEXT NOT NULL,
  public_domain TEXT NOT NULL DEFAULT '',
  backup_retention_days INTEGER NOT NULL DEFAULT 90,
  drive_sync_enabled BOOLEAN NOT NULL DEFAULT FALSE,
  drive_folder_id TEXT NOT NULL DEFAULT '',
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_by TEXT NOT NULL DEFAULT 'system'
);

-- 3.11 Audit Logs
CREATE TABLE IF NOT EXISTS public.audit_logs (
  id TEXT PRIMARY KEY,
  timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  actor TEXT NOT NULL,
  actor_role TEXT NOT NULL,
  action TEXT NOT NULL,
  certificate_id TEXT,
  certificate_number TEXT,
  reason TEXT,
  ip_address TEXT,
  metadata JSONB,
  field_diffs JSONB
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_timestamp_desc
  ON public.audit_logs (timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_cert_id
  ON public.audit_logs (certificate_id);

-- 3.12 Database Backups (Metadata + Gzipped Chunks)
CREATE TABLE IF NOT EXISTS public.database_backups (
  id TEXT PRIMARY KEY,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  created_by TEXT NOT NULL,
  trigger TEXT NOT NULL CHECK (trigger IN ('MANUAL', 'SCHEDULED', 'PRE_RESTORE_SAFETY')),
  certificate_count INTEGER NOT NULL DEFAULT 0,
  reserved_cert_count INTEGER NOT NULL DEFAULT 0,
  reserved_reg_count INTEGER NOT NULL DEFAULT 0,
  audit_log_count INTEGER NOT NULL DEFAULT 0,
  sha256_checksum TEXT NOT NULL,
  verified BOOLEAN NOT NULL DEFAULT FALSE,
  size_bytes INTEGER NOT NULL DEFAULT 0,
  chunk_count INTEGER NOT NULL DEFAULT 0,
  storage_target TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_database_backups_created_at_desc
  ON public.database_backups (created_at DESC);

CREATE TABLE IF NOT EXISTS public.database_backup_chunks (
  id TEXT PRIMARY KEY,
  backup_id TEXT NOT NULL REFERENCES public.database_backups(id) ON DELETE CASCADE,
  chunk_index INTEGER NOT NULL,
  data_base64 TEXT NOT NULL,
  UNIQUE (backup_id, chunk_index)
);

-- 3.13 Drive Sync Logs
CREATE TABLE IF NOT EXISTS public.drive_sync_logs (
  id TEXT PRIMARY KEY,
  certificate_id TEXT NOT NULL,
  certificate_number TEXT NOT NULL,
  attempted_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  status TEXT NOT NULL,
  drive_file_id TEXT,
  error_message TEXT,
  attempt_count INTEGER NOT NULL DEFAULT 1
);

CREATE INDEX IF NOT EXISTS idx_drive_sync_logs_attempted_at_desc
  ON public.drive_sync_logs (attempted_at DESC);

-- 3.14 System Errors
CREATE TABLE IF NOT EXISTS public.system_errors (
  id TEXT PRIMARY KEY,
  timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  route TEXT NOT NULL,
  method TEXT NOT NULL,
  message TEXT NOT NULL,
  code TEXT
);

CREATE INDEX IF NOT EXISTS idx_system_errors_timestamp_desc
  ON public.system_errors (timestamp DESC);

-- ----------------------------------------------------------------------------
-- 4. Row Level Security (RLS) — STRICT DEFAULT DENY FOR ANON / AUTHENTICATED
--    Privileged access runs ONLY through server-side SUPABASE_SERVICE_ROLE_KEY.
-- ----------------------------------------------------------------------------
DO $$
DECLARE
  tbl TEXT;
BEGIN
  FOREACH tbl IN ARRAY ARRAY[
    'certificates',
    'certificate_versions',
    'reserved_certificate_numbers',
    'reserved_scrapping_numbers',
    'vehicle_registration_registry',
    'idempotency_keys',
    'admins',
    'auth_sessions',
    'auth_rate_limits',
    'settings',
    'audit_logs',
    'database_backups',
    'database_backup_chunks',
    'drive_sync_logs',
    'system_errors'
  ]
  LOOP
    EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY;', tbl);
    EXECUTE format('ALTER TABLE public.%I FORCE ROW LEVEL SECURITY;', tbl);
    EXECUTE format('REVOKE ALL ON TABLE public.%I FROM PUBLIC, anon, authenticated;', tbl);
    EXECUTE format('GRANT ALL ON TABLE public.%I TO service_role;', tbl);
  END LOOP;
END;
$$;

-- Revoke sequence usage from public/anon/authenticated; allow service_role only
REVOKE ALL ON SEQUENCE public.certificate_seq_parivahan FROM PUBLIC, anon, authenticated;
REVOKE ALL ON SEQUENCE public.certificate_seq_scrap_route FROM PUBLIC, anon, authenticated;
REVOKE ALL ON SEQUENCE public.scrapping_reg_seq_parivahan FROM PUBLIC, anon, authenticated;
REVOKE ALL ON SEQUENCE public.scrapping_reg_seq_scrap_route FROM PUBLIC, anon, authenticated;
GRANT USAGE, SELECT ON SEQUENCE public.certificate_seq_parivahan TO service_role;
GRANT USAGE, SELECT ON SEQUENCE public.certificate_seq_scrap_route TO service_role;
GRANT USAGE, SELECT ON SEQUENCE public.scrapping_reg_seq_parivahan TO service_role;
GRANT USAGE, SELECT ON SEQUENCE public.scrapping_reg_seq_scrap_route TO service_role;

-- ----------------------------------------------------------------------------
-- 5. Atomic Server-Side RPC Functions (SECURITY DEFINER, service_role ONLY)
-- ----------------------------------------------------------------------------

-- 5.1 Read-only preview of next sequential numbers (does NOT consume sequence)
CREATE OR REPLACE FUNCTION public.peek_next_certificate_numbers(
  p_brand TEXT,
  p_issue_year_short TEXT
)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
  v_brand TEXT := CASE WHEN p_brand = 'scrap_route' THEN 'scrap_route' ELSE 'parivahan' END;
  v_yy TEXT := RIGHT(REGEXP_REPLACE(COALESCE(p_issue_year_short, ''), '[^0-9]', '', 'g'), 2);
  v_cert_val BIGINT;
  v_cert_called BOOLEAN;
  v_reg_val BIGINT;
  v_reg_called BOOLEAN;
  v_next_cert BIGINT;
  v_next_reg BIGINT;
BEGIN
  IF LENGTH(v_yy) <> 2 THEN
    v_yy := TO_CHAR(NOW() AT TIME ZONE 'UTC', 'YY');
  END IF;

  IF v_brand = 'scrap_route' THEN
    SELECT last_value, is_called INTO v_cert_val, v_cert_called FROM public.certificate_seq_scrap_route;
    SELECT last_value, is_called INTO v_reg_val, v_reg_called FROM public.scrapping_reg_seq_scrap_route;
    v_next_cert := CASE WHEN v_cert_called THEN v_cert_val + 1 ELSE v_cert_val END;
    v_next_reg := CASE WHEN v_reg_called THEN v_reg_val + 1 ELSE v_reg_val END;
    RETURN jsonb_build_object(
      'brand', v_brand,
      'certificateNumber', 'SR/' || v_yy || '/R' || LPAD(v_next_cert::TEXT, 7, '0'),
      'scrappingRegNumber', 'SR-REG-' || LPAD(v_next_reg::TEXT, 6, '0'),
      'issueYearShort', v_yy
    );
  ELSE
    SELECT last_value, is_called INTO v_cert_val, v_cert_called FROM public.certificate_seq_parivahan;
    SELECT last_value, is_called INTO v_reg_val, v_reg_called FROM public.scrapping_reg_seq_parivahan;
    v_next_cert := CASE WHEN v_cert_called THEN v_cert_val + 1 ELSE v_cert_val END;
    v_next_reg := CASE WHEN v_reg_called THEN v_reg_val + 1 ELSE v_reg_val END;
    RETURN jsonb_build_object(
      'brand', v_brand,
      'certificateNumber', 'PS/' || v_yy || '/R' || LPAD(v_next_cert::TEXT, 7, '0'),
      'scrappingRegNumber', 'REG-C' || LPAD(v_next_reg::TEXT, 6, '0'),
      'issueYearShort', v_yy
    );
  END IF;
END;
$$;

-- 5.2 Atomically allocate the next sequential certificate & scrapping reg numbers
CREATE OR REPLACE FUNCTION public.allocate_next_certificate_numbers(
  p_brand TEXT,
  p_issue_year_short TEXT
)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
  v_brand TEXT := CASE WHEN p_brand = 'scrap_route' THEN 'scrap_route' ELSE 'parivahan' END;
  v_yy TEXT := RIGHT(REGEXP_REPLACE(COALESCE(p_issue_year_short, ''), '[^0-9]', '', 'g'), 2);
  v_cert_seq BIGINT;
  v_reg_seq BIGINT;
BEGIN
  IF LENGTH(v_yy) <> 2 THEN
    v_yy := TO_CHAR(NOW() AT TIME ZONE 'UTC', 'YY');
  END IF;

  IF v_brand = 'scrap_route' THEN
    v_cert_seq := nextval('public.certificate_seq_scrap_route');
    v_reg_seq := nextval('public.scrapping_reg_seq_scrap_route');
    RETURN jsonb_build_object(
      'brand', v_brand,
      'certificateNumber', 'SR/' || v_yy || '/R' || LPAD(v_cert_seq::TEXT, 7, '0'),
      'scrappingRegNumber', 'SR-REG-' || LPAD(v_reg_seq::TEXT, 6, '0'),
      'issueYearShort', v_yy
    );
  ELSE
    v_cert_seq := nextval('public.certificate_seq_parivahan');
    v_reg_seq := nextval('public.scrapping_reg_seq_parivahan');
    RETURN jsonb_build_object(
      'brand', v_brand,
      'certificateNumber', 'PS/' || v_yy || '/R' || LPAD(v_cert_seq::TEXT, 7, '0'),
      'scrappingRegNumber', 'REG-C' || LPAD(v_reg_seq::TEXT, 6, '0'),
      'issueYearShort', v_yy
    );
  END IF;
END;
$$;

-- 5.3 Atomic First-Run Credential Bootstrap (Never Overwrites Existing Row)
CREATE OR REPLACE FUNCTION public.create_credentials_if_absent(p_creds JSONB)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
  v_inserted INTEGER;
BEGIN
  INSERT INTO public.admins (
    id,
    maker_username,
    maker_password_hash,
    main_admin_password_hash,
    protected_password_hash,
    delete_password_hash,
    session_version,
    bootstrapped_at,
    updated_at
  )
  VALUES (
    'primary_credentials',
    COALESCE(p_creds->>'makerUsername', ''),
    COALESCE(p_creds->>'makerPasswordHash', ''),
    COALESCE(p_creds->>'mainAdminPasswordHash', ''),
    COALESCE(p_creds->>'protectedPasswordHash', ''),
    COALESCE(p_creds->>'deletePasswordHash', ''),
    COALESCE((p_creds->>'sessionVersion')::INTEGER, 1),
    COALESCE((p_creds->>'bootstrappedAt')::TIMESTAMPTZ, NOW()),
    COALESCE((p_creds->>'updatedAt')::TIMESTAMPTZ, NOW())
  )
  ON CONFLICT (id) DO NOTHING;

  GET DIAGNOSTICS v_inserted = ROW_COUNT;
  RETURN v_inserted > 0;
END;
$$;

-- 5.4 Atomic Certificate Creation Transaction
-- Inserts certificate + reserved_certificate_numbers + reserved_scrapping_numbers
-- + vehicle_registration_registry + idempotency_keys + certificate_versions + audit_logs
-- in a single PostgreSQL ACID transaction.
CREATE OR REPLACE FUNCTION public.create_certificate_atomic(
  p_certificate JSONB,
  p_idempotency_key TEXT,
  p_request_fingerprint TEXT,
  p_audit_log JSONB,
  p_initial_version JSONB DEFAULT NULL,
  p_override JSONB DEFAULT NULL
)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
  v_cert_id UUID := (p_certificate->>'id')::UUID;
  v_brand TEXT := CASE WHEN p_certificate->>'brand' = 'scrap_route' THEN 'scrap_route' ELSE 'parivahan' END;
  v_cert_no TEXT := UPPER(TRIM(COALESCE(p_certificate->>'certificateNumber', '')));
  v_reg_no TEXT := UPPER(TRIM(COALESCE(p_certificate->>'scrappingRegNumber', '')));
  v_norm_rc TEXT := UPPER(REGEXP_REPLACE(COALESCE(p_certificate->>'normalizedVehicleRegNumber', p_certificate->>'vehicleRegNumber', ''), '[^A-Za-z0-9]', '', 'g'));
  v_existing_idem RECORD;
  v_existing_rc RECORD;
  v_exc_ids JSONB;
  v_exc_hist JSONB;
  v_now TIMESTAMPTZ := COALESCE((p_certificate->>'createdAt')::TIMESTAMPTZ, NOW());
BEGIN
  -- 1. Check idempotency key inside transaction
  IF p_idempotency_key IS NOT NULL AND LENGTH(TRIM(p_idempotency_key)) > 0 THEN
    SELECT * INTO v_existing_idem
    FROM public.idempotency_keys
    WHERE key = p_idempotency_key
    FOR UPDATE;

    IF FOUND THEN
      IF p_request_fingerprint IS NOT NULL
         AND v_existing_idem.request_fingerprint IS NOT NULL
         AND v_existing_idem.request_fingerprint <> p_request_fingerprint THEN
        RAISE EXCEPTION 'IDEMPOTENCY_PAYLOAD_MISMATCH: Key % already used with a different payload', p_idempotency_key
          USING ERRCODE = '23505';
      END IF;
      RAISE EXCEPTION 'IDEMPOTENCY_CONFLICT: Certificate % already created for key %', v_existing_idem.certificate_number, p_idempotency_key
        USING ERRCODE = '23505';
    END IF;
  END IF;

  -- 2. Enforce permanent uniqueness on certificate_number & scrapping_reg_number
  IF EXISTS (SELECT 1 FROM public.reserved_certificate_numbers WHERE certificate_number = v_cert_no) THEN
    RAISE EXCEPTION 'NUMBER_COLLISION: Certificate number % is already permanently reserved', v_cert_no
      USING ERRCODE = '23505';
  END IF;

  IF EXISTS (SELECT 1 FROM public.reserved_scrapping_numbers WHERE scrapping_reg_number = v_reg_no) THEN
    RAISE EXCEPTION 'NUMBER_COLLISION: Scrapping registration number % is already permanently reserved', v_reg_no
      USING ERRCODE = '23505';
  END IF;

  -- 3. Enforce permanent RC uniqueness unless explicit owner override is provided
  IF v_norm_rc <> '' THEN
    SELECT * INTO v_existing_rc
    FROM public.vehicle_registration_registry
    WHERE normalized_reg_number = v_norm_rc
    FOR UPDATE;

    IF FOUND AND p_override IS NULL THEN
      RAISE EXCEPTION 'DUPLICATE_VEHICLE_REGISTRATION: Vehicle registration % is already linked to %', v_norm_rc, v_existing_rc.certificate_number
        USING ERRCODE = '23505';
    END IF;
  END IF;

  -- 4. Insert primary certificate row
  INSERT INTO public.certificates (
    id, brand, certificate_number, scrapping_reg_number, status, version,
    issue_date, handover_date, owner_name, owner_address, id_proof_type, id_proof_number,
    rc_number, normalized_vehicle_reg_number, maker, vehicle_model, manufacturing_year,
    vehicle_type, vehicle_condition, city, chassis_number, engine_number,
    unhide_chassis_engine, rto_authority, facility_name, facility_rvsf_code,
    facility_address, remarks, qr_token, hash_version, certificate_hash,
    pdf_storage_path, pdf_versions,
    duplicate_override_of_certificate_id, duplicate_override_of_certificate_number,
    duplicate_override_reason, duplicate_override_approved_by, duplicate_override_approved_at,
    created_by, created_by_role, original_record, version_history,
    drive_sync_status, created_at, updated_at
  )
  VALUES (
    v_cert_id,
    v_brand,
    v_cert_no,
    v_reg_no,
    COALESCE(p_certificate->>'status', 'ACTIVE'),
    COALESCE((p_certificate->>'version')::INTEGER, 1),
    COALESCE(p_certificate->>'issueDate', ''),
    COALESCE(p_certificate->>'handoverDate', ''),
    COALESCE(p_certificate->>'ownerName', ''),
    COALESCE(p_certificate->>'ownerAddress', ''),
    COALESCE(p_certificate->>'idProofType', ''),
    COALESCE(p_certificate->>'idProofNumber', ''),
    COALESCE(p_certificate->>'vehicleRegNumber', ''),
    v_norm_rc,
    COALESCE(p_certificate->>'make', ''),
    COALESCE(p_certificate->>'model', ''),
    COALESCE((p_certificate->>'manufactureYear')::INTEGER, 2000),
    COALESCE(p_certificate->>'vehicleType', ''),
    COALESCE(p_certificate->>'vehicleCondition', ''),
    COALESCE(p_certificate->>'city', ''),
    COALESCE(p_certificate->>'chassisNumber', ''),
    COALESCE(p_certificate->>'engineNumber', ''),
    COALESCE((p_certificate->>'unhideChassisEngine')::BOOLEAN, FALSE),
    COALESCE(p_certificate->>'rtoAuthority', ''),
    COALESCE(p_certificate->>'facilityName', ''),
    COALESCE(p_certificate->>'facilityRvsfCode', ''),
    COALESCE(p_certificate->>'facilityAddress', ''),
    COALESCE(p_certificate->>'remarks', ''),
    COALESCE(p_certificate->>'qrToken', ''),
    COALESCE((p_certificate->>'hashVersion')::INTEGER, 2),
    COALESCE(p_certificate->>'canonicalHash', ''),
    p_certificate->>'pdfStoragePath',
    COALESCE(p_certificate->'pdfVersions', '[]'::jsonb),
    CASE WHEN NULLIF(p_certificate->>'duplicateOverrideOfCertificateId', '') IS NOT NULL
         THEN (p_certificate->>'duplicateOverrideOfCertificateId')::UUID ELSE NULL END,
    p_certificate->>'duplicateOverrideOfCertificateNumber',
    p_certificate->>'duplicateOverrideReason',
    p_certificate->>'duplicateOverrideApprovedBy',
    CASE WHEN NULLIF(p_certificate->>'duplicateOverrideApprovedAt', '') IS NOT NULL
         THEN (p_certificate->>'duplicateOverrideApprovedAt')::TIMESTAMPTZ ELSE NULL END,
    COALESCE(p_certificate->>'createdBy', 'system'),
    COALESCE(p_certificate->>'createdByRole', 'maker'),
    p_certificate->'originalRecord',
    COALESCE(p_certificate->'versionHistory', '[]'::jsonb),
    COALESCE(p_certificate->>'driveSyncStatus', 'NOT_CONFIGURED'),
    v_now,
    COALESCE((p_certificate->>'updatedAt')::TIMESTAMPTZ, v_now)
  );

  -- 5. Permanently lock certificate & scrapping registration numbers
  INSERT INTO public.reserved_certificate_numbers (
    certificate_number, brand, status, reserved_at, issued_at, certificate_id
  ) VALUES (v_cert_no, v_brand, 'ISSUED', v_now, v_now, v_cert_id);

  INSERT INTO public.reserved_scrapping_numbers (
    scrapping_reg_number, brand, status, reserved_at, issued_at, certificate_id
  ) VALUES (v_reg_no, v_brand, 'ISSUED', v_now, v_now, v_cert_id);

  -- 6. Upsert vehicle registration registry
  IF v_norm_rc <> '' THEN
    IF v_existing_rc.normalized_reg_number IS NOT NULL THEN
      v_exc_ids := COALESCE(v_existing_rc.exception_certificate_ids, '[]'::jsonb) || to_jsonb(v_cert_id::TEXT);
      v_exc_hist := COALESCE(v_existing_rc.exception_history, '[]'::jsonb) || jsonb_build_array(
        jsonb_build_object(
          'certificateId', v_cert_id::TEXT,
          'certificateNumber', v_cert_no,
          'brand', v_brand,
          'ownerName', COALESCE(p_certificate->>'ownerName', ''),
          'approvedBy', COALESCE(p_override->>'approvedBy', 'main_admin'),
          'reason', COALESCE(p_override->>'reason', ''),
          'approvedAt', COALESCE(p_override->>'approvedAt', v_now::TEXT)
        )
      );
      UPDATE public.vehicle_registration_registry
      SET exception_certificate_ids = v_exc_ids,
          exception_history = v_exc_hist
      WHERE normalized_reg_number = v_norm_rc;
    ELSE
      INSERT INTO public.vehicle_registration_registry (
        normalized_reg_number, display_reg_number, certificate_id,
        certificate_number, brand, owner_name, issue_date, registered_at,
        exception_certificate_ids, exception_history
      ) VALUES (
        v_norm_rc,
        COALESCE(p_certificate->>'vehicleRegNumber', v_norm_rc),
        v_cert_id,
        v_cert_no,
        v_brand,
        COALESCE(p_certificate->>'ownerName', ''),
        COALESCE(p_certificate->>'issueDate', ''),
        v_now,
        '[]'::jsonb,
        '[]'::jsonb
      );
    END IF;
  END IF;

  -- 7. Record idempotency key
  IF p_idempotency_key IS NOT NULL AND LENGTH(TRIM(p_idempotency_key)) > 0 THEN
    INSERT INTO public.idempotency_keys (
      key, certificate_id, certificate_number, request_fingerprint, created_at
    ) VALUES (
      p_idempotency_key, v_cert_id, v_cert_no, p_request_fingerprint, v_now
    );
  END IF;

  -- 8. Record initial append-only version document
  IF p_initial_version IS NOT NULL THEN
    INSERT INTO public.certificate_versions (
      id, certificate_id, certificate_number, brand, version, recorded_at,
      actor, actor_role, event, reason, changed_fields, field_diffs,
      previous_canonical_hash, canonical_hash, pdf_storage_path, data
    ) VALUES (
      COALESCE(p_initial_version->>'id', 'ver_' || v_cert_id::TEXT || '_1'),
      v_cert_id,
      v_cert_no,
      v_brand,
      COALESCE((p_initial_version->>'version')::INTEGER, 1),
      COALESCE((p_initial_version->>'recordedAt')::TIMESTAMPTZ, v_now),
      COALESCE(p_initial_version->>'actor', 'system'),
      COALESCE(p_initial_version->>'actorRole', 'maker'),
      COALESCE(p_initial_version->>'event', 'ISSUED'),
      p_initial_version->>'reason',
      COALESCE(p_initial_version->'changedFields', '[]'::jsonb),
      p_initial_version->'fieldDiffs',
      p_initial_version->>'previousCanonicalHash',
      COALESCE(p_initial_version->>'canonicalHash', ''),
      p_initial_version->>'pdfStoragePath',
      COALESCE(p_initial_version->'data', '{}'::jsonb)
    );
  END IF;

  -- 9. Record audit log
  IF p_audit_log IS NOT NULL THEN
    INSERT INTO public.audit_logs (
      id, timestamp, actor, actor_role, action, certificate_id,
      certificate_number, reason, ip_address, metadata, field_diffs
    ) VALUES (
      COALESCE(p_audit_log->>'id', 'aud_' || v_cert_id::TEXT),
      COALESCE((p_audit_log->>'timestamp')::TIMESTAMPTZ, v_now),
      COALESCE(p_audit_log->>'actor', 'system'),
      COALESCE(p_audit_log->>'actorRole', 'maker'),
      COALESCE(p_audit_log->>'action', 'CERTIFICATE_CREATED'),
      v_cert_id::TEXT,
      v_cert_no,
      p_audit_log->>'reason',
      p_audit_log->>'ipAddress',
      p_audit_log->'metadata',
      p_audit_log->'fieldDiffs'
    );
  END IF;

  RETURN p_certificate;
END;
$$;

-- 5.5 Permanent Delete (Preserves Reserved Numbers Forever)
CREATE OR REPLACE FUNCTION public.permanently_delete_certificate_tx(p_id UUID)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
  v_deleted INTEGER;
BEGIN
  -- Reserved certificate & scrapping registration numbers are intentionally NEVER removed.
  DELETE FROM public.certificates WHERE id = p_id;
  GET DIAGNOSTICS v_deleted = ROW_COUNT;
  RETURN v_deleted > 0;
END;
$$;

-- 5.6 Atomic Backup Restore (Preserves existing reservations, upserts records)
CREATE OR REPLACE FUNCTION public.restore_backup_atomic(
  p_certificates JSONB,
  p_reserved_certs JSONB DEFAULT '[]'::jsonb,
  p_reserved_regs JSONB DEFAULT '[]'::jsonb,
  p_vehicle_registry JSONB DEFAULT '[]'::jsonb,
  p_versions JSONB DEFAULT '[]'::jsonb
)
RETURNS INTEGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
  v_item JSONB;
  v_count INTEGER := 0;
BEGIN
  FOR v_item IN SELECT * FROM jsonb_array_elements(COALESCE(p_certificates, '[]'::jsonb))
  LOOP
    INSERT INTO public.certificates (
      id, brand, certificate_number, scrapping_reg_number, status, version,
      issue_date, handover_date, owner_name, owner_address, id_proof_type, id_proof_number,
      rc_number, normalized_vehicle_reg_number, maker, vehicle_model, manufacturing_year,
      vehicle_type, vehicle_condition, city, chassis_number, engine_number,
      unhide_chassis_engine, rto_authority, facility_name, facility_rvsf_code,
      facility_address, remarks, qr_token, hash_version, certificate_hash,
      pdf_storage_path, pdf_versions, created_by, created_by_role,
      cancelled_at, cancelled_by, cancel_reason, deleted_at, deleted_by, delete_reason,
      original_record, version_history, drive_sync_status, created_at, updated_at
    )
    VALUES (
      (v_item->>'id')::UUID,
      CASE WHEN v_item->>'brand' = 'scrap_route' THEN 'scrap_route' ELSE 'parivahan' END,
      UPPER(TRIM(v_item->>'certificateNumber')),
      UPPER(TRIM(v_item->>'scrappingRegNumber')),
      COALESCE(v_item->>'status', 'ACTIVE'),
      COALESCE((v_item->>'version')::INTEGER, 1),
      COALESCE(v_item->>'issueDate', ''),
      COALESCE(v_item->>'handoverDate', ''),
      COALESCE(v_item->>'ownerName', ''),
      COALESCE(v_item->>'ownerAddress', ''),
      COALESCE(v_item->>'idProofType', ''),
      COALESCE(v_item->>'idProofNumber', ''),
      COALESCE(v_item->>'vehicleRegNumber', ''),
      UPPER(REGEXP_REPLACE(COALESCE(v_item->>'normalizedVehicleRegNumber', v_item->>'vehicleRegNumber', ''), '[^A-Za-z0-9]', '', 'g')),
      COALESCE(v_item->>'make', ''),
      COALESCE(v_item->>'model', ''),
      COALESCE((v_item->>'manufactureYear')::INTEGER, 2000),
      COALESCE(v_item->>'vehicleType', ''),
      COALESCE(v_item->>'vehicleCondition', ''),
      COALESCE(v_item->>'city', ''),
      COALESCE(v_item->>'chassisNumber', ''),
      COALESCE(v_item->>'engineNumber', ''),
      COALESCE((v_item->>'unhideChassisEngine')::BOOLEAN, FALSE),
      COALESCE(v_item->>'rtoAuthority', ''),
      COALESCE(v_item->>'facilityName', ''),
      COALESCE(v_item->>'facilityRvsfCode', ''),
      COALESCE(v_item->>'facilityAddress', ''),
      COALESCE(v_item->>'remarks', ''),
      COALESCE(v_item->>'qrToken', ''),
      COALESCE((v_item->>'hashVersion')::INTEGER, 2),
      COALESCE(v_item->>'canonicalHash', ''),
      v_item->>'pdfStoragePath',
      COALESCE(v_item->'pdfVersions', '[]'::jsonb),
      COALESCE(v_item->>'createdBy', 'system'),
      COALESCE(v_item->>'createdByRole', 'maker'),
      CASE WHEN NULLIF(v_item->>'cancelledAt', '') IS NOT NULL THEN (v_item->>'cancelledAt')::TIMESTAMPTZ ELSE NULL END,
      v_item->>'cancelledBy',
      v_item->>'cancelReason',
      CASE WHEN NULLIF(v_item->>'deletedAt', '') IS NOT NULL THEN (v_item->>'deletedAt')::TIMESTAMPTZ ELSE NULL END,
      v_item->>'deletedBy',
      v_item->>'deleteReason',
      v_item->'originalRecord',
      COALESCE(v_item->'versionHistory', '[]'::jsonb),
      COALESCE(v_item->>'driveSyncStatus', 'NOT_CONFIGURED'),
      COALESCE((v_item->>'createdAt')::TIMESTAMPTZ, NOW()),
      COALESCE((v_item->>'updatedAt')::TIMESTAMPTZ, NOW())
    )
    ON CONFLICT (id) DO UPDATE SET
      status = EXCLUDED.status,
      version = EXCLUDED.version,
      owner_name = EXCLUDED.owner_name,
      owner_address = EXCLUDED.owner_address,
      id_proof_type = EXCLUDED.id_proof_type,
      id_proof_number = EXCLUDED.id_proof_number,
      rc_number = EXCLUDED.rc_number,
      normalized_vehicle_reg_number = EXCLUDED.normalized_vehicle_reg_number,
      maker = EXCLUDED.maker,
      vehicle_model = EXCLUDED.vehicle_model,
      manufacturing_year = EXCLUDED.manufacturing_year,
      vehicle_type = EXCLUDED.vehicle_type,
      vehicle_condition = EXCLUDED.vehicle_condition,
      city = EXCLUDED.city,
      chassis_number = EXCLUDED.chassis_number,
      engine_number = EXCLUDED.engine_number,
      unhide_chassis_engine = EXCLUDED.unhide_chassis_engine,
      rto_authority = EXCLUDED.rto_authority,
      remarks = EXCLUDED.remarks,
      certificate_hash = EXCLUDED.certificate_hash,
      hash_version = EXCLUDED.hash_version,
      pdf_storage_path = EXCLUDED.pdf_storage_path,
      pdf_versions = EXCLUDED.pdf_versions,
      cancelled_at = EXCLUDED.cancelled_at,
      cancelled_by = EXCLUDED.cancelled_by,
      cancel_reason = EXCLUDED.cancel_reason,
      deleted_at = EXCLUDED.deleted_at,
      deleted_by = EXCLUDED.deleted_by,
      delete_reason = EXCLUDED.delete_reason,
      version_history = EXCLUDED.version_history,
      updated_at = NOW();
    v_count := v_count + 1;
  END LOOP;

  FOR v_item IN SELECT * FROM jsonb_array_elements(COALESCE(p_reserved_certs, '[]'::jsonb))
  LOOP
    INSERT INTO public.reserved_certificate_numbers (
      certificate_number, brand, status, reserved_at, issued_at, certificate_id
    )
    VALUES (
      UPPER(TRIM(v_item->>'certificateNumber')),
      CASE WHEN v_item->>'brand' = 'scrap_route' THEN 'scrap_route' ELSE 'parivahan' END,
      COALESCE(v_item->>'status', 'ISSUED'),
      COALESCE((v_item->>'reservedAt')::TIMESTAMPTZ, NOW()),
      CASE WHEN NULLIF(v_item->>'issuedAt', '') IS NOT NULL THEN (v_item->>'issuedAt')::TIMESTAMPTZ ELSE NULL END,
      (v_item->>'certificateId')::UUID
    )
    ON CONFLICT (certificate_number) DO NOTHING;
  END LOOP;

  FOR v_item IN SELECT * FROM jsonb_array_elements(COALESCE(p_reserved_regs, '[]'::jsonb))
  LOOP
    INSERT INTO public.reserved_scrapping_numbers (
      scrapping_reg_number, brand, status, reserved_at, issued_at, certificate_id
    )
    VALUES (
      UPPER(TRIM(v_item->>'scrappingRegNumber')),
      CASE WHEN v_item->>'brand' = 'scrap_route' THEN 'scrap_route' ELSE 'parivahan' END,
      COALESCE(v_item->>'status', 'ISSUED'),
      COALESCE((v_item->>'reservedAt')::TIMESTAMPTZ, NOW()),
      CASE WHEN NULLIF(v_item->>'issuedAt', '') IS NOT NULL THEN (v_item->>'issuedAt')::TIMESTAMPTZ ELSE NULL END,
      (v_item->>'certificateId')::UUID
    )
    ON CONFLICT (scrapping_reg_number) DO NOTHING;
  END LOOP;

  FOR v_item IN SELECT * FROM jsonb_array_elements(COALESCE(p_vehicle_registry, '[]'::jsonb))
  LOOP
    INSERT INTO public.vehicle_registration_registry (
      normalized_reg_number, display_reg_number, certificate_id, certificate_number,
      brand, owner_name, issue_date, registered_at, exception_certificate_ids, exception_history
    )
    VALUES (
      UPPER(REGEXP_REPLACE(COALESCE(v_item->>'normalizedRegNumber', v_item->>'displayRegNumber', ''), '[^A-Za-z0-9]', '', 'g')),
      COALESCE(v_item->>'displayRegNumber', ''),
      (v_item->>'certificateId')::UUID,
      UPPER(TRIM(v_item->>'certificateNumber')),
      CASE WHEN v_item->>'brand' = 'scrap_route' THEN 'scrap_route' ELSE 'parivahan' END,
      COALESCE(v_item->>'ownerName', ''),
      COALESCE(v_item->>'issueDate', ''),
      COALESCE((v_item->>'registeredAt')::TIMESTAMPTZ, NOW()),
      COALESCE(v_item->'exceptionCertificateIds', '[]'::jsonb),
      COALESCE(v_item->'exceptionHistory', '[]'::jsonb)
    )
    ON CONFLICT (normalized_reg_number) DO NOTHING;
  END LOOP;

  FOR v_item IN SELECT * FROM jsonb_array_elements(COALESCE(p_versions, '[]'::jsonb))
  LOOP
    INSERT INTO public.certificate_versions (
      id, certificate_id, certificate_number, brand, version, recorded_at,
      actor, actor_role, event, reason, changed_fields, field_diffs,
      previous_canonical_hash, canonical_hash, pdf_storage_path, data
    )
    VALUES (
      v_item->>'id',
      (v_item->>'certificateId')::UUID,
      UPPER(TRIM(v_item->>'certificateNumber')),
      CASE WHEN v_item->>'brand' = 'scrap_route' THEN 'scrap_route' ELSE 'parivahan' END,
      COALESCE((v_item->>'version')::INTEGER, 1),
      COALESCE((v_item->>'recordedAt')::TIMESTAMPTZ, NOW()),
      COALESCE(v_item->>'actor', 'system'),
      COALESCE(v_item->>'actorRole', 'maker'),
      COALESCE(v_item->>'event', 'ISSUED'),
      v_item->>'reason',
      COALESCE(v_item->'changedFields', '[]'::jsonb),
      v_item->'fieldDiffs',
      v_item->>'previousCanonicalHash',
      COALESCE(v_item->>'canonicalHash', ''),
      v_item->>'pdfStoragePath',
      COALESCE(v_item->'data', '{}'::jsonb)
    )
    ON CONFLICT (id) DO NOTHING;
  END LOOP;

  RETURN v_count;
END;
$$;

-- Restrict ALL RPC functions strictly to service_role (zero anon/public execute)
REVOKE ALL ON FUNCTION public.peek_next_certificate_numbers(TEXT, TEXT) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.allocate_next_certificate_numbers(TEXT, TEXT) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.create_credentials_if_absent(JSONB) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.create_certificate_atomic(JSONB, TEXT, TEXT, JSONB, JSONB, JSONB) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.permanently_delete_certificate_tx(UUID) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.restore_backup_atomic(JSONB, JSONB, JSONB, JSONB, JSONB) FROM PUBLIC, anon, authenticated;

GRANT EXECUTE ON FUNCTION public.peek_next_certificate_numbers(TEXT, TEXT) TO service_role;
GRANT EXECUTE ON FUNCTION public.allocate_next_certificate_numbers(TEXT, TEXT) TO service_role;
GRANT EXECUTE ON FUNCTION public.create_credentials_if_absent(JSONB) TO service_role;
GRANT EXECUTE ON FUNCTION public.create_certificate_atomic(JSONB, TEXT, TEXT, JSONB, JSONB, JSONB) TO service_role;
GRANT EXECUTE ON FUNCTION public.permanently_delete_certificate_tx(UUID) TO service_role;
GRANT EXECUTE ON FUNCTION public.restore_backup_atomic(JSONB, JSONB, JSONB, JSONB, JSONB) TO service_role;
