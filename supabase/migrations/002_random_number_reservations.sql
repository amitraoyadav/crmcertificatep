-- ============================================================================
-- SCRAP ROOT / Parivahan Scrappers — OPTIONAL ADDITIVE MIGRATION 002 (HARDENED)
-- Global Cross-Instance CSPRNG Number Reservation Ledger & Atomic RPCs
-- ============================================================================
-- STATUS: AWAITING OWNER APPROVAL — DO NOT EXECUTE AUTOMATICALLY ON PRODUCTION.
--
-- TARGET: Existing Supabase PostgreSQL project (rhgfmdglxzqyedcjtmob / public)
--
-- SAFETY GUARANTEES:
--   - 100% additive & non-destructive (CREATE TABLE/INDEX/FUNCTION IF NOT EXISTS).
--   - Does NOT alter, delete, or truncate any existing table or historical record.
--   - Does NOT reset or modify certificate_seq_parivahan / scrapping_seq_* sequences.
--   - Does NOT modify existing public.create_certificate_atomic().
--   - Does NOT insert HELD rows into reserved_certificate_numbers or
--     reserved_scrapping_numbers (zero conflict with permanent ledgers).
--   - Forced Row-Level Security: service_role only (PUBLIC/anon/authenticated revoked).
--   - Deadlock-safe cleanup using FOR UPDATE SKIP LOCKED (max 50 expired HELD rows).
--   - Unbiased CSPRNG via rejection sampling on extensions.gen_random_bytes(4).
--   - Idempotent reservation retries via (owner_key, reservation_key).
--   - Atomic single-transaction validate + issue + consume wrapper RPC.
-- ============================================================================

-- 1. Global temporary reservation table
CREATE TABLE IF NOT EXISTS public.number_reservations (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  brand TEXT NOT NULL CHECK (brand IN ('parivahan', 'scrap_route')),
  certificate_number TEXT NOT NULL,
  scrapping_reg_number TEXT NOT NULL,
  owner_key TEXT NOT NULL CHECK (btrim(owner_key) <> ''),
  reservation_key TEXT,
  issue_year_short TEXT NOT NULL CHECK (issue_year_short ~ '^\d{2}$'),
  status TEXT NOT NULL DEFAULT 'HELD'
    CHECK (status IN ('HELD', 'UNCERTAIN', 'CONSUMED', 'RELEASED')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  expires_at TIMESTAMPTZ NOT NULL,
  consumed_at TIMESTAMPTZ,
  consumed_certificate_id UUID,

  -- Enforce existing 7-digit certificate & 6-digit registration formats at DB layer
  CONSTRAINT chk_number_reservations_format CHECK (
    (
      brand = 'parivahan'
      AND certificate_number ~ '^PS/\d{2}/R\d{7}$'
      AND scrapping_reg_number ~ '^REG-C\d{6}$'
    )
    OR
    (
      brand = 'scrap_route'
      AND certificate_number ~ '^SR/\d{2}/R\d{7}$'
      AND scrapping_reg_number ~ '^SR-REG-\d{6}$'
    )
  ),

  -- Enforce audit completeness when marked CONSUMED
  CONSTRAINT chk_number_reservations_consumed_fields CHECK (
    status <> 'CONSUMED'
    OR (consumed_at IS NOT NULL AND consumed_certificate_id IS NOT NULL)
  )
);

-- 2. Authoritative partial UNIQUE indexes (zero duplicate active/uncertain/consumed holds)
CREATE UNIQUE INDEX IF NOT EXISTS uq_number_reservations_active_cert
  ON public.number_reservations (certificate_number)
  WHERE status IN ('HELD', 'UNCERTAIN', 'CONSUMED');

CREATE UNIQUE INDEX IF NOT EXISTS uq_number_reservations_active_reg
  ON public.number_reservations (scrapping_reg_number)
  WHERE status IN ('HELD', 'UNCERTAIN', 'CONSUMED');

-- Idempotent reservation retry uniqueness scoped per owner
CREATE UNIQUE INDEX IF NOT EXISTS uq_number_reservations_owner_res_key
  ON public.number_reservations (owner_key, reservation_key)
  WHERE reservation_key IS NOT NULL;

-- Fast indexed lookup for deadlock-safe expiration pruning (never scans UNCERTAIN/CONSUMED)
CREATE INDEX IF NOT EXISTS idx_number_reservations_expires_held
  ON public.number_reservations (expires_at)
  WHERE status = 'HELD';

CREATE INDEX IF NOT EXISTS idx_number_reservations_owner_status
  ON public.number_reservations (owner_key, status, created_at DESC);

DROP TRIGGER IF EXISTS trg_number_reservations_updated_at ON public.number_reservations;
CREATE TRIGGER trg_number_reservations_updated_at
  BEFORE UPDATE ON public.number_reservations
  FOR EACH ROW
  EXECUTE FUNCTION public.set_updated_at();

-- 3. Forced RLS & least-privilege grants
ALTER TABLE public.number_reservations ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.number_reservations FORCE ROW LEVEL SECURITY;

REVOKE ALL ON TABLE public.number_reservations FROM PUBLIC, anon, authenticated;
GRANT ALL ON TABLE public.number_reservations TO service_role;

DROP POLICY IF EXISTS number_reservations_service_role_only ON public.number_reservations;
CREATE POLICY number_reservations_service_role_only
  ON public.number_reservations
  FOR ALL
  TO service_role
  USING (true)
  WITH CHECK (true);

-- 4. RPC: Atomic CSPRNG pair reservation with unbiased rejection sampling,
--    deadlock-safe expiry cleanup, idempotent retry, and owner isolation.
CREATE OR REPLACE FUNCTION public.reserve_random_certificate_pair(
  p_brand TEXT DEFAULT 'parivahan',
  p_issue_year_short TEXT DEFAULT NULL,
  p_owner_key TEXT DEFAULT NULL,
  p_exclude_cert TEXT DEFAULT NULL,
  p_exclude_reg TEXT DEFAULT NULL,
  p_ttl_seconds INTEGER DEFAULT 900,
  p_reservation_key TEXT DEFAULT NULL
)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions, pg_temp
AS $$
DECLARE
  v_brand TEXT := CASE WHEN p_brand = 'scrap_route' THEN 'scrap_route' ELSE 'parivahan' END;
  v_owner TEXT := btrim(COALESCE(p_owner_key, ''));
  v_res_key TEXT := NULLIF(btrim(COALESCE(p_reservation_key, '')), '');
  v_excl_cert TEXT := NULLIF(UPPER(btrim(COALESCE(p_exclude_cert, ''))), '');
  v_excl_reg TEXT := NULLIF(UPPER(btrim(COALESCE(p_exclude_reg, ''))), '');
  v_yy TEXT := CASE
    WHEN p_issue_year_short IS NOT NULL AND p_issue_year_short ~ '^\d{2}$' THEN p_issue_year_short
    ELSE TO_CHAR(NOW() AT TIME ZONE 'Asia/Kolkata', 'YY')
  END;
  v_ttl INTEGER := GREATEST(60, LEAST(COALESCE(p_ttl_seconds, 900), 3600));
  v_cert_prefix TEXT := CASE WHEN v_brand = 'scrap_route' THEN 'SR' ELSE 'PS' END;
  v_reg_prefix TEXT := CASE WHEN v_brand = 'scrap_route' THEN 'SR-REG-' ELSE 'REG-C' END;
  v_existing public.number_reservations%ROWTYPE;
  v_bytes BYTEA;
  v_u32 BIGINT;
  v_cert_digits INTEGER;
  v_reg_digits INTEGER;
  v_cert_no TEXT;
  v_reg_no TEXT;
  v_expires_at TIMESTAMPTZ := NOW() + make_interval(secs => v_ttl);
  v_row public.number_reservations%ROWTYPE;
  v_attempt INTEGER;
  v_sample INTEGER;
BEGIN
  IF v_owner = '' THEN
    RAISE EXCEPTION 'OWNER_KEY_REQUIRED: Non-empty reservation owner key is required'
      USING ERRCODE = '22023';
  END IF;

  -- 4.1 Idempotent retry: return existing active/uncertain reservation for same (owner, reservation_key)
  IF v_res_key IS NOT NULL THEN
    SELECT * INTO v_existing
    FROM public.number_reservations
    WHERE owner_key = v_owner
      AND reservation_key = v_res_key
      AND (
        status = 'UNCERTAIN'
        OR (status = 'HELD' AND expires_at > NOW())
      )
    LIMIT 1;

    IF FOUND THEN
      RETURN jsonb_build_object(
        'reservationId', v_existing.id,
        'brand', v_existing.brand,
        'certificateNumber', v_existing.certificate_number,
        'scrappingRegNumber', v_existing.scrapping_reg_number,
        'issueYearShort', v_existing.issue_year_short,
        'status', v_existing.status,
        'reservedUntil', to_char(v_existing.expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
        'generationMode', 'csprng_unique',
        'idempotentReplay', true
      );
    END IF;
  END IF;

  -- 4.2 Deadlock-safe bounded pruning of expired HELD rows only (never touches UNCERTAIN/CONSUMED)
  DELETE FROM public.number_reservations
  WHERE id IN (
    SELECT id
    FROM public.number_reservations
    WHERE status = 'HELD' AND expires_at <= NOW()
    ORDER BY expires_at ASC
    LIMIT 50
    FOR UPDATE SKIP LOCKED
  );

  -- 4.3 Release caller's explicitly replaced unused HELD pair (never UNCERTAIN/CONSUMED/other owner)
  IF v_excl_cert IS NOT NULL OR v_excl_reg IS NOT NULL THEN
    UPDATE public.number_reservations
    SET status = 'RELEASED',
        reservation_key = NULL
    WHERE owner_key = v_owner
      AND status = 'HELD'
      AND (
        (v_excl_cert IS NOT NULL AND certificate_number = v_excl_cert)
        OR (v_excl_reg IS NOT NULL AND scrapping_reg_number = v_excl_reg)
      );
  END IF;

  -- 4.4 Up to 25 CSPRNG attempts using unbiased rejection sampling + indexed EXISTS lookups
  FOR v_attempt IN 1..25 LOOP
    -- Unbiased 7-digit suffix [1000000, 9999999] (range = 9,000,000; 477 * 9,000,000 = 4,293,000,000 < 2^32)
    v_cert_digits := NULL;
    FOR v_sample IN 1..8 LOOP
      v_bytes := extensions.gen_random_bytes(4);
      v_u32 := (get_byte(v_bytes, 0)::bigint << 24)
             | (get_byte(v_bytes, 1)::bigint << 16)
             | (get_byte(v_bytes, 2)::bigint << 8)
             |  get_byte(v_bytes, 3)::bigint;
      IF v_u32 < 4293000000 THEN
        v_cert_digits := 1000000 + (v_u32 % 9000000)::integer;
        EXIT;
      END IF;
    END LOOP;

    -- Unbiased 6-digit suffix [100000, 999999] (range = 900,000; 4772 * 900,000 = 4,294,800,000 < 2^32)
    v_reg_digits := NULL;
    FOR v_sample IN 1..8 LOOP
      v_bytes := extensions.gen_random_bytes(4);
      v_u32 := (get_byte(v_bytes, 0)::bigint << 24)
             | (get_byte(v_bytes, 1)::bigint << 16)
             | (get_byte(v_bytes, 2)::bigint << 8)
             |  get_byte(v_bytes, 3)::bigint;
      IF v_u32 < 4294800000 THEN
        v_reg_digits := 100000 + (v_u32 % 900000)::integer;
        EXIT;
      END IF;
    END LOOP;

    IF v_cert_digits IS NULL OR v_reg_digits IS NULL THEN
      CONTINUE;
    END IF;

    v_cert_no := v_cert_prefix || '/' || v_yy || '/R' || v_cert_digits::text;
    v_reg_no  := v_reg_prefix || v_reg_digits::text;

    IF (v_excl_cert IS NOT NULL AND v_cert_no = v_excl_cert)
       OR (v_excl_reg IS NOT NULL AND v_reg_no = v_excl_reg) THEN
      CONTINUE;
    END IF;

    -- Single-key indexed EXISTS checks (zero full table scans)
    IF EXISTS (SELECT 1 FROM public.reserved_certificate_numbers WHERE certificate_number = v_cert_no)
       OR EXISTS (SELECT 1 FROM public.reserved_scrapping_numbers WHERE scrapping_reg_number = v_reg_no)
       OR EXISTS (SELECT 1 FROM public.certificates WHERE certificate_number = v_cert_no)
       OR EXISTS (SELECT 1 FROM public.certificates WHERE scrapping_reg_number = v_reg_no) THEN
      CONTINUE;
    END IF;

    BEGIN
      INSERT INTO public.number_reservations (
        brand, certificate_number, scrapping_reg_number,
        owner_key, reservation_key, issue_year_short, status, expires_at
      ) VALUES (
        v_brand, v_cert_no, v_reg_no,
        v_owner, v_res_key, v_yy, 'HELD', v_expires_at
      )
      RETURNING * INTO v_row;

      RETURN jsonb_build_object(
        'reservationId', v_row.id,
        'brand', v_row.brand,
        'certificateNumber', v_row.certificate_number,
        'scrappingRegNumber', v_row.scrapping_reg_number,
        'issueYearShort', v_row.issue_year_short,
        'status', v_row.status,
        'reservedUntil', to_char(v_row.expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
        'generationMode', 'csprng_unique',
        'idempotentReplay', false
      );
    EXCEPTION WHEN unique_violation THEN
      -- If a concurrent identical idempotent retry won the insert, return its row
      IF v_res_key IS NOT NULL THEN
        SELECT * INTO v_existing
        FROM public.number_reservations
        WHERE owner_key = v_owner
          AND reservation_key = v_res_key
          AND status IN ('HELD', 'UNCERTAIN')
        LIMIT 1;
        IF FOUND THEN
          RETURN jsonb_build_object(
            'reservationId', v_existing.id,
            'brand', v_existing.brand,
            'certificateNumber', v_existing.certificate_number,
            'scrappingRegNumber', v_existing.scrapping_reg_number,
            'issueYearShort', v_existing.issue_year_short,
            'status', v_existing.status,
            'reservedUntil', to_char(v_existing.expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
            'generationMode', 'csprng_unique',
            'idempotentReplay', true
          );
        END IF;
      END IF;
      CONTINUE;
    END;
  END LOOP;

  RAISE EXCEPTION 'NUMBER_GENERATION_EXHAUSTED: Unable to reserve unique random pair after 25 attempts'
    USING ERRCODE = '23505';
END;
$$;

-- 5. RPC: Read-only ownership check before issuance
CREATE OR REPLACE FUNCTION public.check_number_reservation_ownership(
  p_cert_no TEXT,
  p_reg_no TEXT,
  p_owner_key TEXT
)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
  v_cert_no TEXT := NULLIF(UPPER(btrim(COALESCE(p_cert_no, ''))), '');
  v_reg_no TEXT := NULLIF(UPPER(btrim(COALESCE(p_reg_no, ''))), '');
  v_owner TEXT := btrim(COALESCE(p_owner_key, ''));
  v_conflict public.number_reservations%ROWTYPE;
BEGIN
  IF v_owner = '' THEN
    RETURN jsonb_build_object('ok', false, 'reason', 'OWNER_KEY_REQUIRED');
  END IF;

  SELECT * INTO v_conflict
  FROM public.number_reservations
  WHERE status IN ('HELD', 'UNCERTAIN', 'CONSUMED')
    AND (
      (v_cert_no IS NOT NULL AND certificate_number = v_cert_no)
      OR (v_reg_no IS NOT NULL AND scrapping_reg_number = v_reg_no)
    )
    AND (
      status = 'CONSUMED'
      OR (owner_key <> v_owner AND (status = 'UNCERTAIN' OR expires_at > NOW()))
    )
  LIMIT 1;

  IF FOUND THEN
    RETURN jsonb_build_object(
      'ok', false,
      'reason', CASE WHEN v_conflict.status = 'CONSUMED' THEN 'ALREADY_CONSUMED' ELSE 'HELD_BY_OTHER_SESSION' END,
      'status', v_conflict.status,
      'expiresAt', to_char(v_conflict.expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')
    );
  END IF;

  RETURN jsonb_build_object('ok', true);
END;
$$;

-- 6. RPC: Lock hold as UNCERTAIN on ambiguous DB timeout (never prematurely released)
CREATE OR REPLACE FUNCTION public.mark_number_reservation_uncertain(
  p_cert_no TEXT,
  p_reg_no TEXT,
  p_owner_key TEXT,
  p_brand TEXT DEFAULT 'parivahan',
  p_issue_year_short TEXT DEFAULT NULL,
  p_uncertain_ttl_seconds INTEGER DEFAULT 1800
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
  v_cert_no TEXT := UPPER(btrim(COALESCE(p_cert_no, '')));
  v_reg_no TEXT := UPPER(btrim(COALESCE(p_reg_no, '')));
  v_owner TEXT := btrim(COALESCE(p_owner_key, ''));
  v_brand TEXT := CASE WHEN p_brand = 'scrap_route' THEN 'scrap_route' ELSE 'parivahan' END;
  v_yy TEXT := CASE
    WHEN p_issue_year_short IS NOT NULL AND p_issue_year_short ~ '^\d{2}$' THEN p_issue_year_short
    ELSE TO_CHAR(NOW() AT TIME ZONE 'Asia/Kolkata', 'YY')
  END;
  v_ttl INTEGER := GREATEST(300, LEAST(COALESCE(p_uncertain_ttl_seconds, 1800), 86400));
  v_expires_at TIMESTAMPTZ := NOW() + make_interval(secs => v_ttl);
  v_updated INTEGER;
BEGIN
  IF v_cert_no = '' OR v_reg_no = '' OR v_owner = '' THEN
    RETURN FALSE;
  END IF;

  UPDATE public.number_reservations
  SET status = 'UNCERTAIN',
      expires_at = GREATEST(expires_at, v_expires_at)
  WHERE owner_key = v_owner
    AND certificate_number = v_cert_no
    AND scrapping_reg_number = v_reg_no
    AND status IN ('HELD', 'UNCERTAIN');

  GET DIAGNOSTICS v_updated = ROW_COUNT;
  IF v_updated > 0 THEN
    RETURN TRUE;
  END IF;

  BEGIN
    INSERT INTO public.number_reservations (
      brand, certificate_number, scrapping_reg_number,
      owner_key, issue_year_short, status, expires_at
    ) VALUES (
      v_brand, v_cert_no, v_reg_no,
      v_owner, v_yy, 'UNCERTAIN', v_expires_at
    );
    RETURN TRUE;
  EXCEPTION WHEN unique_violation OR check_violation THEN
    -- Already held/consumed or invalid format; leave intact safely
    RETURN FALSE;
  END;
END;
$$;

-- 7. RPC: Release ONLY caller's unused HELD row (never UNCERTAIN/CONSUMED/other owner)
CREATE OR REPLACE FUNCTION public.release_number_reservation(
  p_cert_no TEXT,
  p_reg_no TEXT,
  p_owner_key TEXT
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
  v_cert_no TEXT := UPPER(btrim(COALESCE(p_cert_no, '')));
  v_reg_no TEXT := UPPER(btrim(COALESCE(p_reg_no, '')));
  v_owner TEXT := btrim(COALESCE(p_owner_key, ''));
  v_updated INTEGER;
BEGIN
  IF v_owner = '' OR (v_cert_no = '' AND v_reg_no = '') THEN
    RETURN FALSE;
  END IF;

  UPDATE public.number_reservations
  SET status = 'RELEASED',
      reservation_key = NULL
  WHERE owner_key = v_owner
    AND status = 'HELD'
    AND certificate_number = v_cert_no
    AND scrapping_reg_number = v_reg_no;

  GET DIAGNOSTICS v_updated = ROW_COUNT;
  RETURN v_updated > 0;
END;
$$;

-- 8. RPC: Single-transaction validate ownership + create certificate + consume reservation.
--    Wraps existing public.create_certificate_atomic() WITHOUT modifying it.
CREATE OR REPLACE FUNCTION public.create_certificate_atomic_with_reservation(
  p_certificate JSONB,
  p_idempotency_key TEXT,
  p_request_fingerprint TEXT,
  p_audit_log JSONB,
  p_owner_key TEXT,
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
  v_cert_no TEXT := UPPER(btrim(COALESCE(p_certificate->>'certificateNumber', '')));
  v_reg_no TEXT := UPPER(btrim(COALESCE(p_certificate->>'scrappingRegNumber', '')));
  v_owner TEXT := btrim(COALESCE(p_owner_key, ''));
  v_yy TEXT := SUBSTRING(v_cert_no FROM '^(?:PS|SR)/(\d{2})/R\d{7}$');
  v_res public.number_reservations%ROWTYPE;
  v_result JSONB;
  v_updated INTEGER;
BEGIN
  IF v_owner = '' THEN
    RAISE EXCEPTION 'OWNER_KEY_REQUIRED: Non-empty reservation owner key is required'
      USING ERRCODE = '22023';
  END IF;

  -- 8.0 Check idempotency key FIRST so retries after consumption return
  --     IDEMPOTENCY_CONFLICT / IDEMPOTENCY_PAYLOAD_MISMATCH rather than NUMBER_COLLISION
  IF p_idempotency_key IS NOT NULL AND btrim(p_idempotency_key) <> '' THEN
    PERFORM 1
    FROM public.idempotency_keys
    WHERE key = p_idempotency_key
    FOR UPDATE;
    IF FOUND THEN
      RETURN public.create_certificate_atomic(
        p_certificate,
        p_idempotency_key,
        p_request_fingerprint,
        p_audit_log,
        p_initial_version,
        p_override
      );
    END IF;
  END IF;

  -- 8.1 Lock any existing active/uncertain/consumed row(s) matching either number
  FOR v_res IN
    SELECT *
    FROM public.number_reservations
    WHERE status IN ('HELD', 'UNCERTAIN', 'CONSUMED')
      AND (certificate_number = v_cert_no OR scrapping_reg_number = v_reg_no)
    FOR UPDATE
  LOOP
    IF v_res.status = 'CONSUMED' THEN
      RAISE EXCEPTION 'NUMBER_COLLISION: Reservation already consumed for certificate %', v_res.consumed_certificate_id
        USING ERRCODE = '23505';
    END IF;
    IF v_res.owner_key <> v_owner AND (v_res.status = 'UNCERTAIN' OR v_res.expires_at > NOW()) THEN
      RAISE EXCEPTION 'RESERVATION_OWNERSHIP_CONFLICT: Certificate or registration number is actively reserved by another session'
        USING ERRCODE = '23505';
    END IF;
    -- Same-owner exact match check: reject mismatched cert/reg mixing
    IF v_res.owner_key = v_owner
       AND (v_res.certificate_number <> v_cert_no OR v_res.scrapping_reg_number <> v_reg_no) THEN
      RAISE EXCEPTION 'RESERVATION_PAIR_MISMATCH: Submitted numbers do not match the reserved pair'
        USING ERRCODE = '23505';
    END IF;
    -- Release stale expired HELD row owned by someone else before proceeding
    IF v_res.owner_key <> v_owner AND v_res.status = 'HELD' AND v_res.expires_at <= NOW() THEN
      UPDATE public.number_reservations
      SET status = 'RELEASED',
          reservation_key = NULL
      WHERE id = v_res.id;
    END IF;
  END LOOP;

  -- 8.2 Execute existing authoritative atomic creation transaction (rolls back entirely on error)
  v_result := public.create_certificate_atomic(
    p_certificate,
    p_idempotency_key,
    p_request_fingerprint,
    p_audit_log,
    p_initial_version,
    p_override
  );

  -- 8.3 Atomically consume the caller's reservation row (or insert a CONSUMED audit record)
  UPDATE public.number_reservations
  SET status = 'CONSUMED',
      consumed_at = NOW(),
      consumed_certificate_id = v_cert_id,
      reservation_key = NULL
  WHERE owner_key = v_owner
    AND certificate_number = v_cert_no
    AND scrapping_reg_number = v_reg_no
    AND status IN ('HELD', 'UNCERTAIN');

  GET DIAGNOSTICS v_updated = ROW_COUNT;
  IF v_updated = 0 THEN
    INSERT INTO public.number_reservations (
      brand, certificate_number, scrapping_reg_number,
      owner_key, issue_year_short, status, expires_at,
      consumed_at, consumed_certificate_id
    ) VALUES (
      v_brand, v_cert_no, v_reg_no,
      v_owner, COALESCE(v_yy, TO_CHAR(NOW() AT TIME ZONE 'Asia/Kolkata', 'YY')),
      'CONSUMED', NOW(), NOW(), v_cert_id
    );
  END IF;

  RETURN v_result;
END;
$$;

-- 9. Strict least-privilege EXECUTE grants on all 5 RPCs
REVOKE ALL ON FUNCTION public.reserve_random_certificate_pair(TEXT, TEXT, TEXT, TEXT, TEXT, INTEGER, TEXT)
  FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.reserve_random_certificate_pair(TEXT, TEXT, TEXT, TEXT, TEXT, INTEGER, TEXT)
  TO service_role;

REVOKE ALL ON FUNCTION public.check_number_reservation_ownership(TEXT, TEXT, TEXT)
  FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.check_number_reservation_ownership(TEXT, TEXT, TEXT)
  TO service_role;

REVOKE ALL ON FUNCTION public.mark_number_reservation_uncertain(TEXT, TEXT, TEXT, TEXT, TEXT, INTEGER)
  FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.mark_number_reservation_uncertain(TEXT, TEXT, TEXT, TEXT, TEXT, INTEGER)
  TO service_role;

REVOKE ALL ON FUNCTION public.release_number_reservation(TEXT, TEXT, TEXT)
  FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.release_number_reservation(TEXT, TEXT, TEXT)
  TO service_role;

REVOKE ALL ON FUNCTION public.create_certificate_atomic_with_reservation(JSONB, TEXT, TEXT, JSONB, TEXT, JSONB, JSONB)
  FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.create_certificate_atomic_with_reservation(JSONB, TEXT, TEXT, JSONB, TEXT, JSONB, JSONB)
  TO service_role;
