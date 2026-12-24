import { createClient, type SupabaseClient } from '@supabase/supabase-js';
import type {
  AuditLogEntry,
  BackupDryRunResult,
  BackupSnapshot,
  CandidateNumbers,
  CertificateBrand,
  CertificateRecord,
  CertificateStatus,
  CertificateVersionDocument,
  DriveSyncLog,
  DriveSyncState,
  IdProofType,
  OriginalCertificateSnapshot,
  SystemErrorLog,
  SystemSettings,
  UserRole,
  VehicleRegistrationRegistryRecord,
} from '../shared/types.ts';
import {
  computeSha256,
  generateRecordId,
  normalizeVehicleRegNumber,
  resolveCertificateBrand,
} from './crypto.ts';
import {
  DEFAULT_SETTINGS,
  decodeBackupPayloadChunks,
  encodeBackupPayloadChunks,
  verifyBackupPayloadCompleteness,
  type AuthRateLimitRecord,
  type AuthRateLimitScope,
  type IdempotencyRecord,
  type RegistryStore,
  type ReservedCertNumberRecord,
  type ReservedRegNumberRecord,
  type StoredCredentials,
  type StoredSession,
} from './store.ts';

const VALID_SCHEMA_RE = /^[a-z_][a-z0-9_]*$/i;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export interface SupabaseStoreConfig {
  url: string;
  serviceRoleKey: string;
  schema?: string;
  requestTimeoutMs?: number;
}

export function normalizeSupabaseEnvValue(raw: string | undefined): string {
  if (!raw) return '';
  let cleaned = raw
    .replace(/^\uFEFF/, '')
    .replace(/[\u200B-\u200D\u2060]/g, '')
    .trim()
    .replace(/(?:\\r|\\n)+$/g, '')
    .trim();
  if (
    (cleaned.startsWith('"') && cleaned.endsWith('"') && cleaned.length >= 2) ||
    (cleaned.startsWith("'") && cleaned.endsWith("'") && cleaned.length >= 2)
  ) {
    cleaned = cleaned.slice(1, -1).trim();
  }
  return cleaned.replace(/(?:\\r|\\n)+$/g, '').trim();
}

export function isValidUuid(value: string): boolean {
  return UUID_RE.test(value.trim());
}

export function sanitizeSupabaseError(raw: unknown, maxLen = 360): string {
  const msg =
    raw instanceof Error
      ? raw.message
      : typeof raw === 'object' && raw !== null && 'message' in raw
        ? String((raw as { message: unknown }).message)
        : String(raw ?? 'Unknown database error');
  return msg
    .replace(/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g, '[REDACTED_KEY]')
    .replace(/Bearer\s+[A-Za-z0-9._~+/=-]+/gi, 'Bearer [REDACTED]')
    .replace(/apikey["']?\s*[:=]\s*["']?[A-Za-z0-9._-]+/gi, 'apikey=[REDACTED]')
    .replace(/\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b/g, '[REDACTED_JWT]')
    .replace(/\bsb_secret_[A-Za-z0-9_-]+\b/g, '[REDACTED_SECRET]')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, maxLen);
}

export function extractSafeHost(rawUrl: string): string | null {
  try {
    const parsed = new URL(rawUrl);
    return parsed.host || null;
  } catch {
    return null;
  }
}

function validateSupabaseUrl(rawUrl: string): string {
  const trimmed = rawUrl.trim().replace(/\/+$/, '');
  const parsed = new URL(trimmed);
  const isLoopback =
    parsed.hostname === '127.0.0.1' ||
    parsed.hostname === 'localhost' ||
    parsed.hostname === '[::1]';
  if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && isLoopback)) {
    throw new Error('SUPABASE_URL must use HTTPS (HTTP is allowed only for localhost/127.0.0.1 tests).');
  }
  return trimmed;
}

function validateSchemaName(rawSchema: string | undefined): string {
  const cleaned = normalizeSupabaseEnvValue(rawSchema) || 'public';
  if (!VALID_SCHEMA_RE.test(cleaned)) {
    throw new Error('SUPABASE_DB_SCHEMA must be a valid PostgreSQL identifier.');
  }
  return cleaned;
}

function extractPgErrorCode(error: unknown): string {
  if (error && typeof error === 'object' && 'code' in error) {
    return String((error as { code: unknown }).code ?? '');
  }
  return '';
}

function mapCertificateRow(row: Record<string, unknown>): CertificateRecord {
  const statusRaw = String(row.status ?? 'ACTIVE');
  const status: CertificateStatus =
    statusRaw === 'CANCELLED' || statusRaw === 'SOFT_DELETED' ? statusRaw : 'ACTIVE';
  const brandRaw = String(row.brand ?? 'parivahan');
  const brand: CertificateBrand = brandRaw === 'scrap_route' ? 'scrap_route' : 'parivahan';
  const driveRaw = String(row.drive_sync_status ?? 'NOT_CONFIGURED');
  const driveSyncStatus: DriveSyncState =
    driveRaw === 'PENDING' || driveRaw === 'SYNCED' || driveRaw === 'FAILED'
      ? driveRaw
      : 'NOT_CONFIGURED';

  return {
    id: String(row.id),
    brand,
    certificateNumber: String(row.certificate_number),
    scrappingRegNumber: String(row.scrapping_reg_number),
    status,
    version: Number(row.version ?? 1),
    issueDate: String(row.issue_date ?? ''),
    handoverDate: String(row.handover_date ?? ''),
    ownerName: String(row.owner_name ?? ''),
    ownerAddress: String(row.owner_address ?? ''),
    idProofType: String(row.id_proof_type ?? '') as IdProofType,
    idProofNumber: String(row.id_proof_number ?? ''),
    vehicleRegNumber: String(row.rc_number ?? ''),
    normalizedVehicleRegNumber: String(row.normalized_vehicle_reg_number ?? ''),
    make: String(row.maker ?? ''),
    model: String(row.vehicle_model ?? ''),
    manufactureYear: Number(row.manufacturing_year ?? 2000),
    ...(row.vehicle_type ? { vehicleType: String(row.vehicle_type) } : {}),
    ...(row.vehicle_condition ? { vehicleCondition: String(row.vehicle_condition) } : {}),
    ...(row.city ? { city: String(row.city) } : {}),
    chassisNumber: String(row.chassis_number ?? ''),
    engineNumber: String(row.engine_number ?? ''),
    unhideChassisEngine: Boolean(row.unhide_chassis_engine),
    rtoAuthority: String(row.rto_authority ?? ''),
    facilityName: String(row.facility_name ?? ''),
    facilityRvsfCode: String(row.facility_rvsf_code ?? ''),
    facilityAddress: String(row.facility_address ?? ''),
    remarks: String(row.remarks ?? ''),
    qrToken: String(row.qr_token ?? ''),
    hashVersion: Number(row.hash_version) === 1 ? 1 : 2,
    canonicalHash: String(row.certificate_hash ?? ''),
    ...(row.pdf_storage_path ? { pdfStoragePath: String(row.pdf_storage_path) } : {}),
    pdfVersions: Array.isArray(row.pdf_versions)
      ? (row.pdf_versions as CertificateRecord['pdfVersions'])
      : [],
    ...(row.duplicate_override_of_certificate_id
      ? { duplicateOverrideOfCertificateId: String(row.duplicate_override_of_certificate_id) }
      : {}),
    ...(row.duplicate_override_of_certificate_number
      ? { duplicateOverrideOfCertificateNumber: String(row.duplicate_override_of_certificate_number) }
      : {}),
    ...(row.duplicate_override_reason
      ? { duplicateOverrideReason: String(row.duplicate_override_reason) }
      : {}),
    ...(row.duplicate_override_approved_by
      ? { duplicateOverrideApprovedBy: String(row.duplicate_override_approved_by) }
      : {}),
    ...(row.duplicate_override_approved_at
      ? { duplicateOverrideApprovedAt: String(row.duplicate_override_approved_at) }
      : {}),
    createdAt: String(row.created_at),
    updatedAt: String(row.updated_at),
    createdBy: String(row.created_by ?? 'system'),
    createdByRole: String(row.created_by_role) === 'main_admin' ? 'main_admin' : 'maker',
    ...(row.cancelled_at ? { cancelledAt: String(row.cancelled_at) } : {}),
    ...(row.cancelled_by ? { cancelledBy: String(row.cancelled_by) } : {}),
    ...(row.cancel_reason ? { cancelReason: String(row.cancel_reason) } : {}),
    ...(row.deleted_at ? { deletedAt: String(row.deleted_at) } : {}),
    ...(row.deleted_by ? { deletedBy: String(row.deleted_by) } : {}),
    ...(row.delete_reason ? { deleteReason: String(row.delete_reason) } : {}),
    ...(row.original_record && typeof row.original_record === 'object'
      ? { originalRecord: row.original_record as OriginalCertificateSnapshot }
      : {}),
    versionHistory: Array.isArray(row.version_history)
      ? (row.version_history as CertificateRecord['versionHistory'])
      : [],
    driveSyncStatus,
    ...(row.drive_file_id ? { driveFileId: String(row.drive_file_id) } : {}),
    ...(row.drive_synced_at ? { driveSyncedAt: String(row.drive_synced_at) } : {}),
    ...(row.drive_last_error ? { driveLastError: String(row.drive_last_error) } : {}),
  };
}

function certificateToRow(cert: CertificateRecord): Record<string, unknown> {
  const brand = resolveCertificateBrand(cert);
  const normRc =
    cert.normalizedVehicleRegNumber || normalizeVehicleRegNumber(cert.vehicleRegNumber);
  return {
    id: cert.id,
    brand,
    certificate_number: cert.certificateNumber.trim().toUpperCase(),
    scrapping_reg_number: cert.scrappingRegNumber.trim().toUpperCase(),
    status: cert.status,
    version: cert.version,
    issue_date: cert.issueDate,
    handover_date: cert.handoverDate,
    owner_name: cert.ownerName,
    owner_address: cert.ownerAddress ?? '',
    id_proof_type: cert.idProofType ?? '',
    id_proof_number: cert.idProofNumber ?? '',
    rc_number: cert.vehicleRegNumber,
    normalized_vehicle_reg_number: normRc,
    maker: cert.make,
    vehicle_model: cert.model,
    manufacturing_year: Number(cert.manufactureYear),
    vehicle_type: cert.vehicleType ?? '',
    vehicle_condition: cert.vehicleCondition ?? '',
    city: cert.city ?? '',
    chassis_number: cert.chassisNumber,
    engine_number: cert.engineNumber,
    unhide_chassis_engine: Boolean(cert.unhideChassisEngine),
    rto_authority: cert.rtoAuthority ?? '',
    facility_name: cert.facilityName ?? '',
    facility_rvsf_code: cert.facilityRvsfCode ?? '',
    facility_address: cert.facilityAddress ?? '',
    remarks: cert.remarks ?? '',
    qr_token: cert.qrToken,
    hash_version: cert.hashVersion === 1 ? 1 : 2,
    certificate_hash: cert.canonicalHash,
    pdf_storage_path: cert.pdfStoragePath ?? null,
    pdf_versions: cert.pdfVersions ?? [],
    duplicate_override_of_certificate_id: cert.duplicateOverrideOfCertificateId ?? null,
    duplicate_override_of_certificate_number: cert.duplicateOverrideOfCertificateNumber ?? null,
    duplicate_override_reason: cert.duplicateOverrideReason ?? null,
    duplicate_override_approved_by: cert.duplicateOverrideApprovedBy ?? null,
    duplicate_override_approved_at: cert.duplicateOverrideApprovedAt ?? null,
    created_by: cert.createdBy,
    created_by_role: cert.createdByRole,
    cancelled_at: cert.cancelledAt ?? null,
    cancelled_by: cert.cancelledBy ?? null,
    cancel_reason: cert.cancelReason ?? null,
    deleted_at: cert.deletedAt ?? null,
    deleted_by: cert.deletedBy ?? null,
    delete_reason: cert.deleteReason ?? null,
    original_record: cert.originalRecord ?? null,
    version_history: cert.versionHistory ?? [],
    drive_sync_status: cert.driveSyncStatus ?? 'NOT_CONFIGURED',
    drive_file_id: cert.driveFileId ?? null,
    drive_synced_at: cert.driveSyncedAt ?? null,
    drive_last_error: cert.driveLastError ?? null,
    created_at: cert.createdAt,
    updated_at: cert.updatedAt,
  };
}

function mapVersionRow(row: Record<string, unknown>): CertificateVersionDocument {
  return {
    id: String(row.id),
    certificateId: String(row.certificate_id),
    certificateNumber: String(row.certificate_number),
    brand: String(row.brand) === 'scrap_route' ? 'scrap_route' : 'parivahan',
    version: Number(row.version ?? 1),
    recordedAt: String(row.recorded_at),
    actor: String(row.actor),
    actorRole: String(row.actor_role) === 'main_admin' ? 'main_admin' : 'maker',
    event: String(row.event) as CertificateVersionDocument['event'],
    ...(row.reason ? { reason: String(row.reason) } : {}),
    changedFields: Array.isArray(row.changed_fields) ? (row.changed_fields as string[]) : [],
    ...(Array.isArray(row.field_diffs)
      ? { fieldDiffs: row.field_diffs as CertificateVersionDocument['fieldDiffs'] }
      : {}),
    ...(row.previous_canonical_hash
      ? { previousCanonicalHash: String(row.previous_canonical_hash) }
      : {}),
    canonicalHash: String(row.canonical_hash),
    ...(row.pdf_storage_path ? { pdfStoragePath: String(row.pdf_storage_path) } : {}),
    data: (row.data ?? {}) as CertificateVersionDocument['data'],
  };
}

function mapAuditRow(row: Record<string, unknown>): AuditLogEntry {
  return {
    id: String(row.id),
    timestamp: String(row.timestamp),
    actor: String(row.actor),
    actorRole: String(row.actor_role) as AuditLogEntry['actorRole'],
    action: String(row.action) as AuditLogEntry['action'],
    ...(row.certificate_id ? { certificateId: String(row.certificate_id) } : {}),
    ...(row.certificate_number ? { certificateNumber: String(row.certificate_number) } : {}),
    ...(row.reason ? { reason: String(row.reason) } : {}),
    ...(row.ip_address ? { ipAddress: String(row.ip_address) } : {}),
    ...(row.metadata && typeof row.metadata === 'object'
      ? { metadata: row.metadata as AuditLogEntry['metadata'] }
      : {}),
    ...(Array.isArray(row.field_diffs)
      ? { fieldDiffs: row.field_diffs as AuditLogEntry['fieldDiffs'] }
      : {}),
  };
}

function mapVehicleRegistryRow(row: Record<string, unknown>): VehicleRegistrationRegistryRecord {
  return {
    normalizedRegNumber: String(row.normalized_reg_number),
    displayRegNumber: String(row.display_reg_number),
    certificateId: String(row.certificate_id),
    certificateNumber: String(row.certificate_number),
    brand: String(row.brand) === 'scrap_route' ? 'scrap_route' : 'parivahan',
    ownerName: String(row.owner_name),
    issueDate: String(row.issue_date),
    registeredAt: String(row.registered_at),
    ...(Array.isArray(row.exception_certificate_ids)
      ? { exceptionCertificateIds: row.exception_certificate_ids as string[] }
      : {}),
    ...(Array.isArray(row.exception_history)
      ? {
          exceptionHistory:
            row.exception_history as VehicleRegistrationRegistryRecord['exceptionHistory'],
        }
      : {}),
  };
}

// ============================================================================
// SERVER-SIDE SUPABASE POSTGRESQL STORE (service_role key ONLY — never client)
// ============================================================================
export class SupabaseStore implements RegistryStore {
  readonly mode = 'supabase' as const;
  readonly databaseHost: string | null;
  readonly databaseSchema: string;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  private readonly client: SupabaseClient<any, any, string, any, any>;
  private readonly requestTimeoutMs: number;

  constructor(config: SupabaseStoreConfig) {
    const validatedUrl = validateSupabaseUrl(config.url);
    const serviceRoleKey = normalizeSupabaseEnvValue(config.serviceRoleKey);
    if (!serviceRoleKey) {
      throw new Error('SUPABASE_SERVICE_ROLE_KEY is required for server-side SupabaseStore.');
    }
    this.databaseSchema = validateSchemaName(config.schema);
    this.databaseHost = extractSafeHost(validatedUrl);
    this.requestTimeoutMs = config.requestTimeoutMs ?? 12_000;

    this.client = createClient(validatedUrl, serviceRoleKey, {
      auth: {
        persistSession: false,
        autoRefreshToken: false,
        detectSessionInUrl: false,
      },
      db: {
        schema: this.databaseSchema,
      },
      global: {
        fetch: (input, init) => {
          const timeoutSignal = AbortSignal.timeout(this.requestTimeoutMs);
          const mergedSignal = init?.signal
            ? AbortSignal.any([init.signal, timeoutSignal])
            : timeoutSignal;
          return fetch(input, { ...init, signal: mergedSignal });
        },
      },
    });
  }

  private async fetchAllRows<T extends Record<string, unknown>>(
    table: string,
    orderCol?: string,
    ascending = false,
    tiebreakerCol?: string
  ): Promise<T[]> {
    const pageSize = 1000;
    const maxPages = 500; // hard safety cap = 500,000 rows
    const collected: T[] = [];

    for (let page = 0; page < maxPages; page++) {
      const from = page * pageSize;
      const to = from + pageSize - 1;
      let query = this.client.from(table).select('*');
      if (orderCol) {
        query = query.order(orderCol, { ascending });
      }
      if (tiebreakerCol && tiebreakerCol !== orderCol) {
        query = query.order(tiebreakerCol, { ascending: true });
      }
      const { data, error } = await query.range(from, to);
      if (error) {
        throw new Error(`Supabase read failed on "${table}": ${sanitizeSupabaseError(error)}`);
      }
      const rows = (data ?? []) as T[];
      collected.push(...rows);
      if (rows.length < pageSize) {
        return collected;
      }
    }

    throw new Error(`Supabase pagination limit reached on "${table}" (>${pageSize * maxPages} rows).`);
  }

  async ping(): Promise<{ ok: boolean; latencyMs: number; message: string }> {
    const start = Date.now();
    try {
      const { error, status, statusText } = await this.client
        .from('settings')
        .select('id')
        .limit(1);
      const latencyMs = Date.now() - start;
      if (error) {
        const pgCode = extractPgErrorCode(error);
        const hint =
          error && typeof error === 'object' && 'hint' in error && (error as { hint?: unknown }).hint
            ? ` (${String((error as { hint: unknown }).hint)})`
            : '';
        const detail = sanitizeSupabaseError(error) || statusText || 'Unknown error';
        const prefix = status ? `HTTP ${status}` : 'Error';
        const codePart = pgCode ? ` [${pgCode}]` : '';
        return {
          ok: false,
          latencyMs,
          message: `Supabase health check failed: ${prefix}${codePart}: ${detail}${sanitizeSupabaseError(hint, 160)}`,
        };
      }
      return {
        ok: true,
        latencyMs,
        message: `Connected to Supabase PostgreSQL (${this.databaseHost ?? 'unknown'}/${this.databaseSchema})`,
      };
    } catch (err) {
      return {
        ok: false,
        latencyMs: Date.now() - start,
        message: `Supabase connection error: ${sanitizeSupabaseError(err)}`,
      };
    }
  }

  async countCollection(table: string): Promise<number> {
    if (!VALID_SCHEMA_RE.test(table)) {
      throw new Error('Invalid table name for countCollection.');
    }
    const { count, error } = await this.client
      .from(table)
      .select('*', { head: true, count: 'exact' });
    if (error) {
      throw new Error(`Supabase count failed on "${table}": ${sanitizeSupabaseError(error)}`);
    }
    return count ?? 0;
  }

  // Sequential numbering via PostgreSQL sequences (zero wasted values on peek)
  async peekNextCandidateNumbers(
    issueYearShort: string,
    brand: CertificateBrand = 'parivahan'
  ): Promise<CandidateNumbers> {
    const { data, error } = await this.client.rpc('peek_next_certificate_numbers', {
      p_brand: brand,
      p_issue_year_short: issueYearShort,
    });
    if (error || !data) {
      throw new Error(
        `Supabase peek_next_certificate_numbers failed: ${sanitizeSupabaseError(error ?? 'empty response')}`
      );
    }
    return data as CandidateNumbers;
  }

  async allocateNextCertificateNumbers(
    issueYearShort: string,
    brand: CertificateBrand = 'parivahan'
  ): Promise<CandidateNumbers> {
    const { data, error } = await this.client.rpc('allocate_next_certificate_numbers', {
      p_brand: brand,
      p_issue_year_short: issueYearShort,
    });
    if (error || !data) {
      throw new Error(
        `Supabase allocate_next_certificate_numbers failed: ${sanitizeSupabaseError(error ?? 'empty response')}`
      );
    }
    return data as CandidateNumbers;
  }

  // Credentials, Sessions & Settings
  async getCredentials(): Promise<StoredCredentials | null> {
    const { data, error } = await this.client
      .from('admins')
      .select('*')
      .eq('id', 'primary_credentials')
      .maybeSingle();
    if (error) {
      throw new Error(`Supabase credentials read failed: ${sanitizeSupabaseError(error)}`);
    }
    if (!data) return null;
    const row = data as Record<string, unknown>;
    return {
      makerUsername: String(row.maker_username),
      makerPasswordHash: String(row.maker_password_hash),
      mainAdminPasswordHash: String(row.main_admin_password_hash),
      protectedPasswordHash: String(row.protected_password_hash),
      deletePasswordHash: String(row.delete_password_hash),
      sessionVersion: Number(row.session_version ?? 1),
      bootstrappedAt: String(row.bootstrapped_at),
      updatedAt: String(row.updated_at),
    };
  }

  async saveCredentials(creds: StoredCredentials): Promise<void> {
    const { error } = await this.client.from('admins').upsert(
      {
        id: 'primary_credentials',
        maker_username: creds.makerUsername,
        maker_password_hash: creds.makerPasswordHash,
        main_admin_password_hash: creds.mainAdminPasswordHash,
        protected_password_hash: creds.protectedPasswordHash,
        delete_password_hash: creds.deletePasswordHash,
        session_version: creds.sessionVersion,
        bootstrapped_at: creds.bootstrappedAt,
        updated_at: creds.updatedAt,
      },
      { onConflict: 'id' }
    );
    if (error) {
      throw new Error(`Supabase credentials save failed: ${sanitizeSupabaseError(error)}`);
    }
  }

  async createCredentialsIfAbsent(creds: StoredCredentials): Promise<boolean> {
    const { data, error } = await this.client.rpc('create_credentials_if_absent', {
      p_creds: creds,
    });
    if (error) {
      throw new Error(`Supabase credentials bootstrap failed: ${sanitizeSupabaseError(error)}`);
    }
    return Boolean(data);
  }

  async createSession(session: StoredSession): Promise<void> {
    const { error } = await this.client.from('auth_sessions').upsert(
      {
        id: session.id,
        username: session.username,
        role: session.role,
        session_version: session.sessionVersion,
        issued_at: session.issuedAt,
        expires_at: session.expiresAt,
        remember_me: Boolean(session.rememberMe),
        scrap_route_authorized_until: session.scrapRouteAuthorizedUntil ?? null,
        revoked: Boolean(session.revoked),
        revoked_at: session.revokedAt ?? null,
      },
      { onConflict: 'id' }
    );
    if (error) {
      throw new Error(`Supabase createSession failed: ${sanitizeSupabaseError(error)}`);
    }
  }

  async getSession(sessionId: string): Promise<StoredSession | null> {
    const { data, error } = await this.client
      .from('auth_sessions')
      .select('*')
      .eq('id', sessionId)
      .maybeSingle();
    if (error) {
      throw new Error(`Supabase getSession failed: ${sanitizeSupabaseError(error)}`);
    }
    if (!data) return null;
    const row = data as Record<string, unknown>;
    return {
      id: String(row.id),
      username: String(row.username),
      role: String(row.role) as UserRole,
      sessionVersion: Number(row.session_version),
      issuedAt: Number(row.issued_at),
      expiresAt: Number(row.expires_at),
      rememberMe: Boolean(row.remember_me),
      ...(row.scrap_route_authorized_until !== null && row.scrap_route_authorized_until !== undefined
        ? { scrapRouteAuthorizedUntil: Number(row.scrap_route_authorized_until) }
        : {}),
      revoked: Boolean(row.revoked),
      ...(row.revoked_at ? { revokedAt: String(row.revoked_at) } : {}),
    };
  }

  async updateSessionScrapRouteAuth(
    sessionId: string,
    authorizedUntil: number | null
  ): Promise<void> {
    const { error } = await this.client
      .from('auth_sessions')
      .update({ scrap_route_authorized_until: authorizedUntil })
      .eq('id', sessionId);
    if (error) {
      throw new Error(`Supabase updateSessionScrapRouteAuth failed: ${sanitizeSupabaseError(error)}`);
    }
  }

  async revokeSession(sessionId: string): Promise<void> {
    const { error } = await this.client
      .from('auth_sessions')
      .update({ revoked: true, revoked_at: new Date().toISOString() })
      .eq('id', sessionId);
    if (error) {
      throw new Error(`Supabase revokeSession failed: ${sanitizeSupabaseError(error)}`);
    }
  }

  async getAuthRateLimit(keyHash: string): Promise<AuthRateLimitRecord | null> {
    const { data, error } = await this.client
      .from('auth_rate_limits')
      .select('*')
      .eq('key_hash', keyHash)
      .maybeSingle();
    if (error) {
      throw new Error(`Supabase getAuthRateLimit failed: ${sanitizeSupabaseError(error)}`);
    }
    if (!data) return null;
    const row = data as Record<string, unknown>;
    return {
      keyHash: String(row.key_hash),
      scope: String(row.scope) as AuthRateLimitScope,
      failures: Array.isArray(row.failures) ? (row.failures as number[]) : [],
      lockedUntil: Number(row.locked_until ?? 0),
      softLockCycles: Number(row.soft_lock_cycles ?? 0),
      lastFailureAt: Number(row.last_failure_at ?? 0),
      updatedAt: String(row.updated_at),
    };
  }

  async saveAuthRateLimit(record: AuthRateLimitRecord): Promise<void> {
    const { error } = await this.client.from('auth_rate_limits').upsert(
      {
        key_hash: record.keyHash,
        scope: record.scope,
        failures: record.failures,
        locked_until: record.lockedUntil,
        soft_lock_cycles: record.softLockCycles,
        last_failure_at: record.lastFailureAt,
        updated_at: record.updatedAt,
      },
      { onConflict: 'key_hash' }
    );
    if (error) {
      throw new Error(`Supabase saveAuthRateLimit failed: ${sanitizeSupabaseError(error)}`);
    }
  }

  async deleteAuthRateLimit(keyHash: string): Promise<void> {
    const { error } = await this.client
      .from('auth_rate_limits')
      .delete()
      .eq('key_hash', keyHash);
    if (error) {
      throw new Error(`Supabase deleteAuthRateLimit failed: ${sanitizeSupabaseError(error)}`);
    }
  }

  async clearAuthRateLimits(scope?: AuthRateLimitScope): Promise<number> {
    const query = scope
      ? this.client.from('auth_rate_limits').delete().eq('scope', scope).select('key_hash')
      : this.client.from('auth_rate_limits').delete().neq('key_hash', '').select('key_hash');
    const { data, error } = await query;
    if (error) {
      throw new Error(`Supabase clearAuthRateLimits failed: ${sanitizeSupabaseError(error)}`);
    }
    return Array.isArray(data) ? data.length : 0;
  }

  async getSettings(): Promise<SystemSettings> {
    const { data, error } = await this.client
      .from('settings')
      .select('*')
      .eq('id', 'facility_settings')
      .maybeSingle();
    if (error) {
      throw new Error(`Supabase getSettings failed: ${sanitizeSupabaseError(error)}`);
    }
    if (!data) {
      return {
        ...DEFAULT_SETTINGS,
        publicDomain: process.env.PUBLIC_APP_URL?.trim() || '',
      };
    }
    const row = data as Record<string, unknown>;
    return {
      facilityName: String(row.facility_name ?? DEFAULT_SETTINGS.facilityName),
      facilityRvsfCode: String(row.facility_rvsf_code ?? DEFAULT_SETTINGS.facilityRvsfCode),
      facilityAddress: String(row.facility_address ?? DEFAULT_SETTINGS.facilityAddress),
      facilityPhone: String(row.facility_phone ?? DEFAULT_SETTINGS.facilityPhone),
      facilityEmail: String(row.facility_email ?? DEFAULT_SETTINGS.facilityEmail),
      authorizedSignatory: String(row.authorized_signatory ?? DEFAULT_SETTINGS.authorizedSignatory),
      signatoryDesignation: String(row.signatory_designation ?? DEFAULT_SETTINGS.signatoryDesignation),
      publicDomain: String(row.public_domain ?? '') || process.env.PUBLIC_APP_URL?.trim() || '',
      backupRetentionDays: Number(row.backup_retention_days ?? 90),
      driveSyncEnabled: Boolean(row.drive_sync_enabled),
      driveFolderId: String(row.drive_folder_id ?? ''),
      updatedAt: String(row.updated_at ?? DEFAULT_SETTINGS.updatedAt),
      updatedBy: String(row.updated_by ?? 'system'),
    };
  }

  async saveSettings(settings: SystemSettings): Promise<void> {
    const { error } = await this.client.from('settings').upsert(
      {
        id: 'facility_settings',
        facility_name: settings.facilityName,
        facility_rvsf_code: settings.facilityRvsfCode,
        facility_address: settings.facilityAddress,
        facility_phone: settings.facilityPhone,
        facility_email: settings.facilityEmail,
        authorized_signatory: settings.authorizedSignatory,
        signatory_designation: settings.signatoryDesignation,
        public_domain: settings.publicDomain,
        backup_retention_days: settings.backupRetentionDays,
        drive_sync_enabled: settings.driveSyncEnabled,
        drive_folder_id: settings.driveFolderId,
        updated_at: settings.updatedAt,
        updated_by: settings.updatedBy,
      },
      { onConflict: 'id' }
    );
    if (error) {
      throw new Error(`Supabase saveSettings failed: ${sanitizeSupabaseError(error)}`);
    }
  }

  // Reservations & RC Registry
  async isCertNumberReserved(certNumber: string): Promise<boolean> {
    const { data, error } = await this.client
      .from('reserved_certificate_numbers')
      .select('certificate_number')
      .eq('certificate_number', certNumber.trim().toUpperCase())
      .maybeSingle();
    if (error) {
      throw new Error(`Supabase isCertNumberReserved failed: ${sanitizeSupabaseError(error)}`);
    }
    return Boolean(data);
  }

  async isScrappingRegReserved(regNumber: string): Promise<boolean> {
    const { data, error } = await this.client
      .from('reserved_scrapping_numbers')
      .select('scrapping_reg_number')
      .eq('scrapping_reg_number', regNumber.trim().toUpperCase())
      .maybeSingle();
    if (error) {
      throw new Error(`Supabase isScrappingRegReserved failed: ${sanitizeSupabaseError(error)}`);
    }
    return Boolean(data);
  }

  async hasCertificateWithCertNumber(certNumber: string): Promise<boolean> {
    const normalized = certNumber.trim().toUpperCase();
    if (!normalized) return false;
    const { data, error } = await this.client
      .from('certificates')
      .select('id')
      .eq('certificate_number', normalized)
      .maybeSingle();
    if (error) {
      throw new Error(
        `Supabase hasCertificateWithCertNumber failed: ${sanitizeSupabaseError(error)}`
      );
    }
    return Boolean(data);
  }

  async hasCertificateWithScrappingReg(regNumber: string): Promise<boolean> {
    const normalized = regNumber.trim().toUpperCase();
    if (!normalized) return false;
    const { data, error } = await this.client
      .from('certificates')
      .select('id')
      .eq('scrapping_reg_number', normalized)
      .maybeSingle();
    if (error) {
      throw new Error(
        `Supabase hasCertificateWithScrappingReg failed: ${sanitizeSupabaseError(error)}`
      );
    }
    return Boolean(data);
  }

  async getReservedCounts(): Promise<{ certCount: number; regCount: number }> {
    const [certRes, regRes] = await Promise.all([
      this.client
        .from('reserved_certificate_numbers')
        .select('certificate_number', { count: 'exact', head: true }),
      this.client
        .from('reserved_scrapping_numbers')
        .select('scrapping_reg_number', { count: 'exact', head: true }),
    ]);
    if (certRes.error) {
      throw new Error(`Supabase count reserved certs failed: ${sanitizeSupabaseError(certRes.error)}`);
    }
    if (regRes.error) {
      throw new Error(`Supabase count reserved regs failed: ${sanitizeSupabaseError(regRes.error)}`);
    }
    return {
      certCount: certRes.count ?? 0,
      regCount: regRes.count ?? 0,
    };
  }

  async getAllReservedNumbers(): Promise<{
    certNumbers: ReservedCertNumberRecord[];
    regNumbers: ReservedRegNumberRecord[];
  }> {
    const [certRows, regRows] = await Promise.all([
      this.fetchAllRows<Record<string, unknown>>('reserved_certificate_numbers', 'certificate_number', true),
      this.fetchAllRows<Record<string, unknown>>('reserved_scrapping_numbers', 'scrapping_reg_number', true),
    ]);
    return {
      certNumbers: certRows.map((r) => ({
        certificateNumber: String(r.certificate_number),
        brand: String(r.brand) === 'scrap_route' ? 'scrap_route' : 'parivahan',
        status: String(r.status ?? 'ISSUED') as ReservedCertNumberRecord['status'],
        reservedAt: String(r.reserved_at),
        ...(r.issued_at ? { issuedAt: String(r.issued_at) } : {}),
        certificateId: String(r.certificate_id),
      })),
      regNumbers: regRows.map((r) => ({
        scrappingRegNumber: String(r.scrapping_reg_number),
        brand: String(r.brand) === 'scrap_route' ? 'scrap_route' : 'parivahan',
        status: String(r.status ?? 'ISSUED') as ReservedRegNumberRecord['status'],
        reservedAt: String(r.reserved_at),
        ...(r.issued_at ? { issuedAt: String(r.issued_at) } : {}),
        certificateId: String(r.certificate_id),
      })),
    };
  }

  async getVehicleRegistrationRecord(
    normalizedReg: string
  ): Promise<VehicleRegistrationRegistryRecord | null> {
    const key = normalizeVehicleRegNumber(normalizedReg);
    if (!key) return null;
    const { data, error } = await this.client
      .from('vehicle_registration_registry')
      .select('*')
      .eq('normalized_reg_number', key)
      .maybeSingle();
    if (error) {
      throw new Error(`Supabase getVehicleRegistrationRecord failed: ${sanitizeSupabaseError(error)}`);
    }
    return data ? mapVehicleRegistryRow(data as Record<string, unknown>) : null;
  }

  async getAllVehicleRegistrationRecords(): Promise<VehicleRegistrationRegistryRecord[]> {
    const rows = await this.fetchAllRows<Record<string, unknown>>(
      'vehicle_registration_registry',
      'normalized_reg_number',
      true
    );
    return rows.map(mapVehicleRegistryRow);
  }

  async findCertificatesByNormalizedVehicleReg(
    normalizedReg: string
  ): Promise<CertificateRecord[]> {
    const key = normalizeVehicleRegNumber(normalizedReg);
    if (!key) return [];
    const { data, error } = await this.client
      .from('certificates')
      .select('*')
      .eq('normalized_vehicle_reg_number', key);
    if (error) {
      throw new Error(
        `Supabase findCertificatesByNormalizedVehicleReg failed: ${sanitizeSupabaseError(error)}`
      );
    }
    return (data ?? []).map((r) => mapCertificateRow(r as Record<string, unknown>));
  }

  // Idempotency
  async getIdempotencyRecord(key: string): Promise<IdempotencyRecord | null> {
    const { data, error } = await this.client
      .from('idempotency_keys')
      .select('*')
      .eq('key', key)
      .maybeSingle();
    if (error) {
      throw new Error(`Supabase getIdempotencyRecord failed: ${sanitizeSupabaseError(error)}`);
    }
    if (!data) return null;
    const row = data as Record<string, unknown>;
    return {
      key: String(row.key),
      certificateId: String(row.certificate_id),
      certificateNumber: String(row.certificate_number),
      ...(row.request_fingerprint ? { requestFingerprint: String(row.request_fingerprint) } : {}),
      createdAt: String(row.created_at),
    };
  }

  // Atomic Certificate Creation via PostgreSQL ACID RPC Transaction
  async createCertificateAtomic(params: Parameters<RegistryStore['createCertificateAtomic']>[0]): Promise<CertificateRecord> {
    const { error } = await this.client.rpc('create_certificate_atomic', {
      p_certificate: params.certificate,
      p_idempotency_key: params.idempotencyKey,
      p_request_fingerprint: params.requestFingerprint ?? null,
      p_audit_log: params.auditLog,
      p_initial_version: params.initialVersionDoc ?? null,
      p_override: params.vehicleRegistrationOverride ?? null,
    });

    if (error) {
      const msg = sanitizeSupabaseError(error);
      const code = extractPgErrorCode(error);
      if (msg.includes('IDEMPOTENCY_PAYLOAD_MISMATCH')) {
        const err = new Error('Idempotency key was already used for a different certificate payload.');
        (err as NodeJS.ErrnoException).code = 'IDEMPOTENCY_PAYLOAD_MISMATCH';
        throw err;
      }
      if (msg.includes('DUPLICATE_VEHICLE_REGISTRATION')) {
        const err = new Error(msg);
        (err as NodeJS.ErrnoException).code = 'DUPLICATE_VEHICLE_REGISTRATION';
        throw err;
      }
      if (
        code === '23505' ||
        msg.includes('NUMBER_COLLISION') ||
        msg.includes('IDEMPOTENCY_CONFLICT') ||
        msg.toLowerCase().includes('duplicate key')
      ) {
        const err = new Error(msg);
        (err as NodeJS.ErrnoException).code = 'NUMBER_COLLISION';
        throw err;
      }
      throw new Error(`Supabase atomic certificate commit failed: ${msg}`);
    }

    return structuredClone(params.certificate);
  }

  // Append-Only Version History
  async appendCertificateVersion(versionDoc: CertificateVersionDocument): Promise<void> {
    const { error } = await this.client.from('certificate_versions').insert({
      id: versionDoc.id,
      certificate_id: versionDoc.certificateId,
      certificate_number: versionDoc.certificateNumber,
      brand: versionDoc.brand,
      version: versionDoc.version,
      recorded_at: versionDoc.recordedAt,
      actor: versionDoc.actor,
      actor_role: versionDoc.actorRole,
      event: versionDoc.event,
      reason: versionDoc.reason ?? null,
      changed_fields: versionDoc.changedFields ?? [],
      field_diffs: versionDoc.fieldDiffs ?? null,
      previous_canonical_hash: versionDoc.previousCanonicalHash ?? null,
      canonical_hash: versionDoc.canonicalHash,
      pdf_storage_path: versionDoc.pdfStoragePath ?? null,
      data: versionDoc.data,
    });
    if (error) {
      throw new Error(`Supabase appendCertificateVersion failed: ${sanitizeSupabaseError(error)}`);
    }
  }

  async getCertificateVersions(certificateId: string): Promise<CertificateVersionDocument[]> {
    if (!isValidUuid(certificateId)) return [];
    const { data, error } = await this.client
      .from('certificate_versions')
      .select('*')
      .eq('certificate_id', certificateId)
      .order('version', { ascending: false })
      .order('recorded_at', { ascending: false });
    if (error) {
      throw new Error(`Supabase getCertificateVersions failed: ${sanitizeSupabaseError(error)}`);
    }
    return (data ?? []).map((r) => mapVersionRow(r as Record<string, unknown>));
  }

  async getAllCertificateVersions(): Promise<CertificateVersionDocument[]> {
    const rows = await this.fetchAllRows<Record<string, unknown>>(
      'certificate_versions',
      'recorded_at',
      false,
      'id'
    );
    return rows.map(mapVersionRow);
  }

  // Certificate Reads & Mutations
  async getCertificateById(id: string): Promise<CertificateRecord | null> {
    if (!isValidUuid(id)) return null;
    const { data, error } = await this.client
      .from('certificates')
      .select('*')
      .eq('id', id)
      .maybeSingle();
    if (error) {
      throw new Error(`Supabase getCertificateById failed: ${sanitizeSupabaseError(error)}`);
    }
    return data ? mapCertificateRow(data as Record<string, unknown>) : null;
  }

  async getCertificateByNumber(certNumber: string): Promise<CertificateRecord | null> {
    const normalized = certNumber.trim().toUpperCase();
    if (!normalized) return null;
    const { data, error } = await this.client
      .from('certificates')
      .select('*')
      .eq('certificate_number', normalized)
      .maybeSingle();
    if (error) {
      throw new Error(`Supabase getCertificateByNumber failed: ${sanitizeSupabaseError(error)}`);
    }
    return data ? mapCertificateRow(data as Record<string, unknown>) : null;
  }

  async getRecentActiveCertificates(limit: number): Promise<CertificateRecord[]> {
    const capped = Math.min(Math.max(1, limit), 5);
    const { data, error } = await this.client
      .from('certificates')
      .select('*')
      .neq('status', 'SOFT_DELETED')
      .order('created_at', { ascending: false })
      .limit(capped);
    if (error) {
      throw new Error(`Supabase getRecentActiveCertificates failed: ${sanitizeSupabaseError(error)}`);
    }
    return (data ?? []).map((r) => mapCertificateRow(r as Record<string, unknown>));
  }

  async getAllCertificates(): Promise<CertificateRecord[]> {
    const rows = await this.fetchAllRows<Record<string, unknown>>(
      'certificates',
      'created_at',
      false,
      'id'
    );
    return rows.map(mapCertificateRow);
  }

  async saveCertificate(cert: CertificateRecord): Promise<void> {
    const row = certificateToRow(cert);
    const { error } = await this.client
      .from('certificates')
      .upsert(row, { onConflict: 'id' });
    if (error) {
      throw new Error(`Supabase saveCertificate failed: ${sanitizeSupabaseError(error)}`);
    }
  }

  async permanentlyDeleteCertificate(id: string): Promise<void> {
    if (!isValidUuid(id)) {
      throw new Error('Invalid certificate UUID.');
    }
    const { error } = await this.client.rpc('permanently_delete_certificate_tx', {
      p_id: id,
    });
    if (error) {
      throw new Error(`Supabase permanentlyDeleteCertificate failed: ${sanitizeSupabaseError(error)}`);
    }
  }

  // Audit Logs
  async addAuditLog(entry: AuditLogEntry): Promise<void> {
    const { error } = await this.client.from('audit_logs').insert({
      id: entry.id,
      timestamp: entry.timestamp,
      actor: entry.actor,
      actor_role: entry.actorRole,
      action: entry.action,
      certificate_id: entry.certificateId ?? null,
      certificate_number: entry.certificateNumber ?? null,
      reason: entry.reason ?? null,
      ip_address: entry.ipAddress ?? null,
      metadata: entry.metadata ?? null,
      field_diffs: entry.fieldDiffs ?? null,
    });
    if (error) {
      throw new Error(`Supabase addAuditLog failed: ${sanitizeSupabaseError(error)}`);
    }
  }

  async getAuditLogs(limit = 200): Promise<AuditLogEntry[]> {
    const capped = Math.min(Math.max(1, limit), 500);
    const { data, error } = await this.client
      .from('audit_logs')
      .select('*')
      .order('timestamp', { ascending: false })
      .limit(capped);
    if (error) {
      throw new Error(`Supabase getAuditLogs failed: ${sanitizeSupabaseError(error)}`);
    }
    return (data ?? []).map((r) => mapAuditRow(r as Record<string, unknown>));
  }

  async getAllAuditLogs(): Promise<AuditLogEntry[]> {
    const rows = await this.fetchAllRows<Record<string, unknown>>(
      'audit_logs',
      'timestamp',
      false,
      'id'
    );
    return rows.map(mapAuditRow);
  }

  // Backups (Gzipped Chunked Snapshots with SHA-256 Read-Back Verification)
  async createBackup(
    createdBy: string,
    trigger: BackupSnapshot['trigger']
  ): Promise<BackupSnapshot> {
    const [certs, reserved, vehicleRegRecords, versions, auditLogs, settings] = await Promise.all([
      this.getAllCertificates(),
      this.getAllReservedNumbers(),
      this.getAllVehicleRegistrationRecords(),
      this.getAllCertificateVersions(),
      this.getAllAuditLogs(),
      this.getSettings(),
    ]);

    const pdfReferences = certs.map((c) => ({
      certificateId: c.id,
      certificateNumber: c.certificateNumber,
      brand: resolveCertificateBrand(c),
      version: c.version,
      pdfStoragePath: c.pdfStoragePath ?? null,
      pdfVersions: c.pdfVersions ?? [],
      driveFileId: c.driveFileId ?? null,
      driveSyncStatus: c.driveSyncStatus,
    }));

    const payloadObj = {
      schemaVersion: 3,
      exportedAt: new Date().toISOString(),
      certificates: certs,
      reservedCertNumbers: reserved.certNumbers,
      reservedRegNumbers: reserved.regNumbers,
      vehicleRegistrationRegistry: vehicleRegRecords,
      certificateVersions: versions,
      auditLogs,
      pdfReferences,
      settings,
    };

    const payloadJson = JSON.stringify(payloadObj);
    const sha256Checksum = computeSha256(payloadJson);
    const { chunks } = encodeBackupPayloadChunks(payloadJson);
    const backupId = generateRecordId('bkp');

    const { error: metaErr } = await this.client.from('database_backups').insert({
      id: backupId,
      created_at: payloadObj.exportedAt,
      created_by: createdBy,
      trigger,
      certificate_count: certs.length,
      reserved_cert_count: reserved.certNumbers.length,
      reserved_reg_count: reserved.regNumbers.length,
      audit_log_count: auditLogs.length,
      sha256_checksum: sha256Checksum,
      verified: false,
      size_bytes: Buffer.byteLength(payloadJson, 'utf8'),
      chunk_count: chunks.length,
      storage_target: `Supabase PostgreSQL (${this.databaseHost ?? 'unknown'}/${this.databaseSchema})`,
    });
    if (metaErr) {
      throw new Error(`Supabase backup metadata insert failed: ${sanitizeSupabaseError(metaErr)}`);
    }

    for (let i = 0; i < chunks.length; i++) {
      const { error: chunkErr } = await this.client.from('database_backup_chunks').insert({
        id: `${backupId}_chunk_${i}`,
        backup_id: backupId,
        chunk_index: i,
        data_base64: chunks[i],
      });
      if (chunkErr) {
        await this.client.from('database_backups').delete().eq('id', backupId);
        throw new Error(`Supabase backup chunk insert failed: ${sanitizeSupabaseError(chunkErr)}`);
      }
    }

    // Read-back SHA-256 + 6-dimension completeness check
    const downloaded = await this.getBackupDownload(backupId);
    const shaOk = computeSha256(downloaded.payloadJson) === sha256Checksum;
    const completeness = verifyBackupPayloadCompleteness(downloaded.payloadJson, {
      certificates: certs,
      reservedCertCount: reserved.certNumbers.length,
      reservedRegCount: reserved.regNumbers.length,
      vehicleRegCount: vehicleRegRecords.length,
      certificateVersionCount: versions.length,
    });
    if (!shaOk || !completeness.ok) {
      await this.client.from('database_backups').delete().eq('id', backupId);
      const detail = !completeness.ok ? completeness.reason : 'SHA-256 mismatch';
      throw new Error(`Backup post-write verification failed (${detail}).`);
    }

    const { error: verifyErr } = await this.client
      .from('database_backups')
      .update({ verified: true })
      .eq('id', backupId);
    if (verifyErr) {
      throw new Error(`Supabase backup verify update failed: ${sanitizeSupabaseError(verifyErr)}`);
    }

    return {
      id: backupId,
      createdAt: payloadObj.exportedAt,
      createdBy,
      trigger,
      certificateCount: certs.length,
      reservedCertCount: reserved.certNumbers.length,
      reservedRegCount: reserved.regNumbers.length,
      auditLogCount: auditLogs.length,
      sha256Checksum,
      verified: true,
      sizeBytes: Buffer.byteLength(payloadJson, 'utf8'),
      storageTarget: `Supabase PostgreSQL (${this.databaseHost ?? 'unknown'}/${this.databaseSchema})`,
    };
  }

  async listBackups(): Promise<BackupSnapshot[]> {
    const { data, error } = await this.client
      .from('database_backups')
      .select('*')
      .order('created_at', { ascending: false })
      .limit(200);
    if (error) {
      throw new Error(`Supabase listBackups failed: ${sanitizeSupabaseError(error)}`);
    }
    return (data ?? []).map((row) => {
      const r = row as Record<string, unknown>;
      return {
        id: String(r.id),
        createdAt: String(r.created_at),
        createdBy: String(r.created_by),
        trigger: String(r.trigger) as BackupSnapshot['trigger'],
        certificateCount: Number(r.certificate_count ?? 0),
        reservedCertCount: Number(r.reserved_cert_count ?? 0),
        reservedRegCount: Number(r.reserved_reg_count ?? 0),
        auditLogCount: Number(r.audit_log_count ?? 0),
        sha256Checksum: String(r.sha256_checksum),
        verified: Boolean(r.verified),
        sizeBytes: Number(r.size_bytes ?? 0),
        storageTarget: String(r.storage_target ?? 'Supabase PostgreSQL'),
      };
    });
  }

  async getBackupDownload(backupId: string): Promise<{
    filename: string;
    sha256Checksum: string;
    payloadJson: string;
  }> {
    const { data: meta, error: metaErr } = await this.client
      .from('database_backups')
      .select('*')
      .eq('id', backupId)
      .maybeSingle();
    if (metaErr) {
      throw new Error(`Supabase getBackupDownload metadata failed: ${sanitizeSupabaseError(metaErr)}`);
    }
    if (!meta) throw new Error('Backup snapshot not found.');

    const expectedChunkCount = Number((meta as Record<string, unknown>).chunk_count ?? 0);
    const pageSize = 500;
    const maxPages = 1000;
    const chunkRows: Array<{ chunk_index: number; data_base64: string }> = [];

    for (let page = 0; page < maxPages; page++) {
      const from = page * pageSize;
      const to = from + pageSize - 1;
      const { data: pageData, error: chunkErr } = await this.client
        .from('database_backup_chunks')
        .select('chunk_index, data_base64')
        .eq('backup_id', backupId)
        .order('chunk_index', { ascending: true })
        .range(from, to);
      if (chunkErr) {
        throw new Error(`Supabase getBackupDownload chunks failed: ${sanitizeSupabaseError(chunkErr)}`);
      }
      const rows = (pageData ?? []) as Array<{ chunk_index: number; data_base64: string }>;
      chunkRows.push(...rows);
      if (rows.length < pageSize) break;
    }

    if (expectedChunkCount > 0 && chunkRows.length !== expectedChunkCount) {
      throw new Error(
        `Backup snapshot ${backupId} is incomplete: expected ${expectedChunkCount} chunk(s), received ${chunkRows.length}.`
      );
    }
    for (let i = 0; i < chunkRows.length; i++) {
      if (Number(chunkRows[i].chunk_index) !== i) {
        throw new Error(
          `Backup snapshot ${backupId} chunk sequence is corrupted at index ${i} (found ${chunkRows[i].chunk_index}).`
        );
      }
    }

    const chunkStrings = chunkRows.map((c) => String(c.data_base64));
    const payloadJson = decodeBackupPayloadChunks(chunkStrings);
    return {
      filename: `parivahan_backup_${backupId}.json`,
      sha256Checksum: String((meta as Record<string, unknown>).sha256_checksum),
      payloadJson,
    };
  }

  async dryRunRestoreBackup(backupId: string): Promise<BackupDryRunResult> {
    const [downloaded, currentCerts, reserved] = await Promise.all([
      this.getBackupDownload(backupId),
      this.getAllCertificates(),
      this.getAllReservedNumbers(),
    ]);
    const computedChecksum = computeSha256(downloaded.payloadJson);
    const checksumValid = computedChecksum === downloaded.sha256Checksum;
    const warnings: string[] = [];
    if (!checksumValid) {
      warnings.push('SHA-256 checksum mismatch! Do NOT restore this snapshot.');
    }
    const parsed = JSON.parse(downloaded.payloadJson) as {
      certificates?: CertificateRecord[];
      reservedCertNumbers?: unknown[];
    };
    const snapCerts = parsed.certificates ?? [];
    const snapIds = new Set(snapCerts.map((c) => c.id));
    const onlyInCurrent = currentCerts.filter((c) => !snapIds.has(c.id)).length;
    if (onlyInCurrent > 0) {
      warnings.push(
        `${onlyInCurrent} certificate(s) issued after this snapshot will remain untouched and preserved.`
      );
    }
    return {
      backupId,
      checksumValid,
      computedChecksum,
      storedChecksum: downloaded.sha256Checksum,
      currentCertificateCount: currentCerts.length,
      snapshotCertificateCount: snapCerts.length,
      certificatesToRestore: snapCerts.length,
      certificatesOnlyInCurrent: onlyInCurrent,
      reservedNumbersPreserved: reserved.certNumbers.length + reserved.regNumbers.length,
      safeToRestore: checksumValid,
      warnings,
    };
  }

  async restoreBackup(
    backupId: string,
    actor: string
  ): Promise<{ restoredCount: number; safetyBackupId: string }> {
    const dryRun = await this.dryRunRestoreBackup(backupId);
    if (!dryRun.checksumValid) {
      throw new Error('Cannot restore corrupted backup: SHA-256 verification failed.');
    }
    const safetyBackup = await this.createBackup(actor, 'PRE_RESTORE_SAFETY');
    const downloaded = await this.getBackupDownload(backupId);
    const parsed = JSON.parse(downloaded.payloadJson) as {
      certificates?: CertificateRecord[];
      reservedCertNumbers?: ReservedCertNumberRecord[];
      reservedRegNumbers?: ReservedRegNumberRecord[];
      vehicleRegistrationRegistry?: VehicleRegistrationRegistryRecord[];
      certificateVersions?: CertificateVersionDocument[];
    };

    const { data, error } = await this.client.rpc('restore_backup_atomic', {
      p_certificates: parsed.certificates ?? [],
      p_reserved_certs: parsed.reservedCertNumbers ?? [],
      p_reserved_regs: parsed.reservedRegNumbers ?? [],
      p_vehicle_registry: parsed.vehicleRegistrationRegistry ?? [],
      p_versions: parsed.certificateVersions ?? [],
    });
    if (error) {
      throw new Error(`Supabase restore_backup_atomic failed: ${sanitizeSupabaseError(error)}`);
    }
    return {
      restoredCount: Number(data ?? (parsed.certificates?.length ?? 0)),
      safetyBackupId: safetyBackup.id,
    };
  }

  // Drive Sync Logs
  async addDriveSyncLog(log: DriveSyncLog): Promise<void> {
    const { error } = await this.client.from('drive_sync_logs').insert({
      id: log.id,
      certificate_id: log.certificateId,
      certificate_number: log.certificateNumber,
      attempted_at: log.attemptedAt,
      status: log.status,
      drive_file_id: log.driveFileId ?? null,
      error_message: log.errorMessage ?? null,
      attempt_count: log.attemptCount,
    });
    if (error) {
      throw new Error(`Supabase addDriveSyncLog failed: ${sanitizeSupabaseError(error)}`);
    }
  }

  async getDriveSyncLogs(limit = 100): Promise<DriveSyncLog[]> {
    const capped = Math.min(Math.max(1, limit), 500);
    const { data, error } = await this.client
      .from('drive_sync_logs')
      .select('*')
      .order('attempted_at', { ascending: false })
      .limit(capped);
    if (error) {
      throw new Error(`Supabase getDriveSyncLogs failed: ${sanitizeSupabaseError(error)}`);
    }
    return (data ?? []).map((row) => {
      const r = row as Record<string, unknown>;
      return {
        id: String(r.id),
        certificateId: String(r.certificate_id),
        certificateNumber: String(r.certificate_number),
        attemptedAt: String(r.attempted_at),
        status: String(r.status) as DriveSyncState,
        ...(r.drive_file_id ? { driveFileId: String(r.drive_file_id) } : {}),
        ...(r.error_message ? { errorMessage: String(r.error_message) } : {}),
        attemptCount: Number(r.attempt_count ?? 1),
      };
    });
  }

  // System Errors
  async addSystemError(err: SystemErrorLog): Promise<void> {
    const { error } = await this.client.from('system_errors').insert({
      id: err.id,
      timestamp: err.timestamp,
      route: err.route,
      method: err.method,
      message: sanitizeSupabaseError(err.message, 500),
      code: err.code ?? null,
    });
    if (error) {
      throw new Error(`Supabase addSystemError failed: ${sanitizeSupabaseError(error)}`);
    }
  }

  async getSystemErrors(limit = 100): Promise<SystemErrorLog[]> {
    const capped = Math.min(Math.max(1, limit), 500);
    const { data, error } = await this.client
      .from('system_errors')
      .select('*')
      .order('timestamp', { ascending: false })
      .limit(capped);
    if (error) {
      throw new Error(`Supabase getSystemErrors failed: ${sanitizeSupabaseError(error)}`);
    }
    return (data ?? []).map((row) => {
      const r = row as Record<string, unknown>;
      return {
        id: String(r.id),
        timestamp: String(r.timestamp),
        route: String(r.route),
        method: String(r.method),
        message: String(r.message),
        ...(r.code ? { code: String(r.code) } : {}),
      };
    });
  }

  async getAllIdempotencyRecords(): Promise<
    Array<{
      key: string;
      certificateId: string;
      certificateNumber: string;
      requestFingerprint?: string;
      createdAt: string;
    }>
  > {
    const rows = await this.fetchAllRows<Record<string, unknown>>(
      'idempotency_keys',
      'created_at',
      false,
      'key'
    );
    return rows.map((r) => ({
      key: String(r.key),
      certificateId: String(r.certificate_id),
      certificateNumber: String(r.certificate_number),
      ...(r.request_fingerprint ? { requestFingerprint: String(r.request_fingerprint) } : {}),
      createdAt: String(r.created_at),
    }));
  }

  async getAllDriveSyncLogs(): Promise<DriveSyncLog[]> {
    const rows = await this.fetchAllRows<Record<string, unknown>>(
      'drive_sync_logs',
      'attempted_at',
      false,
      'id'
    );
    return rows.map((r) => ({
      id: String(r.id),
      certificateId: String(r.certificate_id),
      certificateNumber: String(r.certificate_number),
      attemptedAt: String(r.attempted_at),
      status: String(r.status) as DriveSyncState,
      ...(r.drive_file_id ? { driveFileId: String(r.drive_file_id) } : {}),
      ...(r.error_message ? { errorMessage: String(r.error_message) } : {}),
      attemptCount: Number(r.attempt_count ?? 1),
    }));
  }

  async getAllSystemErrors(): Promise<SystemErrorLog[]> {
    const rows = await this.fetchAllRows<Record<string, unknown>>(
      'system_errors',
      'timestamp',
      false,
      'id'
    );
    return rows.map((r) => ({
      id: String(r.id),
      timestamp: String(r.timestamp),
      route: String(r.route),
      method: String(r.method),
      message: String(r.message),
      ...(r.code ? { code: String(r.code) } : {}),
    }));
  }
}
