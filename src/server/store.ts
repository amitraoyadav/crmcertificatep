import { gunzipSync, gzipSync } from 'node:zlib';
import type {
  AuditLogEntry,
  BackupDryRunResult,
  BackupSnapshot,
  CandidateNumbers,
  CertificateBrand,
  CertificateRecord,
  CertificateVersionDocument,
  DriveSyncLog,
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
  timingSafeStringEqual,
} from './crypto.ts';
import {
  SupabaseStore,
  normalizeSupabaseEnvValue,
} from './supabaseStore.ts';

export { SupabaseStore, normalizeSupabaseEnvValue, sanitizeSupabaseError } from './supabaseStore.ts';

export interface ReservedCertNumberRecord {
  certificateNumber: string;
  brand?: CertificateBrand;
  status?: 'RESERVED' | 'ISSUED' | 'CANCELLED' | 'ARCHIVED';
  reservedAt: string;
  issuedAt?: string;
  certificateId: string;
}

export interface ReservedRegNumberRecord {
  scrappingRegNumber: string;
  brand?: CertificateBrand;
  status?: 'RESERVED' | 'ISSUED' | 'CANCELLED' | 'ARCHIVED';
  reservedAt: string;
  issuedAt?: string;
  certificateId: string;
}

export interface StoredCredentials {
  makerUsername: string;
  makerPasswordHash: string;
  mainAdminPasswordHash: string;
  protectedPasswordHash: string;
  deletePasswordHash: string;
  sessionVersion: number;
  bootstrappedAt: string;
  updatedAt: string;
}

export interface StoredSession {
  id: string;
  username: string;
  role: UserRole;
  sessionVersion: number;
  issuedAt: number;
  expiresAt: number;
  rememberMe?: boolean;
  scrapRouteAuthorizedUntil?: number;
  revoked: boolean;
  revokedAt?: string;
}

export type AuthRateLimitScope = 'maker' | 'main_admin' | 'scrap_route_pin';

export interface AuthRateLimitRecord {
  keyHash: string;
  scope: AuthRateLimitScope;
  failures: number[];
  lockedUntil: number;
  softLockCycles: number;
  lastFailureAt: number;
  updatedAt: string;
}

export interface IdempotencyRecord {
  key: string;
  certificateId: string;
  certificateNumber: string;
  requestFingerprint?: string;
  createdAt: string;
}

interface StoredBackupDocument extends BackupSnapshot {
  payloadJson: string;
}

export const DEFAULT_SETTINGS: SystemSettings = {
  facilityName: 'Parivahan Scrappers Authorized RVSF',
  facilityRvsfCode: 'RVSF-IND-2026-001',
  facilityAddress: 'Authorized Vehicle Scrapping Yard, Industrial Area Phase II, India',
  facilityPhone: '+91-1800-000-0000',
  facilityEmail: 'compliance@parivahanscrappers.in',
  authorizedSignatory: 'Authorized RVSF Officer',
  signatoryDesignation: 'Facility Compliance Head',
  publicDomain: '',
  backupRetentionDays: 90,
  driveSyncEnabled: false,
  driveFolderId: '',
  updatedAt: new Date().toISOString(),
  updatedBy: 'system',
};

export interface RegistryStore {
  readonly mode: 'supabase' | 'staging_memory' | 'supabase_unconfigured';
  readonly databaseHost: string | null;
  readonly databaseSchema: string | null;
  readonly missingEnvVars?: string[];

  // Connectivity probe
  ping(): Promise<{ ok: boolean; latencyMs: number; message: string }>;

  // Sequential numbering (PostgreSQL sequences in Supabase)
  peekNextCandidateNumbers(
    issueYearShort: string,
    brand?: CertificateBrand
  ): Promise<CandidateNumbers>;
  allocateNextCertificateNumbers(
    issueYearShort: string,
    brand?: CertificateBrand
  ): Promise<CandidateNumbers>;

  // Credentials, Sessions & Settings
  getCredentials(): Promise<StoredCredentials | null>;
  saveCredentials(creds: StoredCredentials): Promise<void>;
  createCredentialsIfAbsent(creds: StoredCredentials): Promise<boolean>;
  createSession(session: StoredSession): Promise<void>;
  getSession(sessionId: string): Promise<StoredSession | null>;
  updateSessionScrapRouteAuth(sessionId: string, authorizedUntil: number | null): Promise<void>;
  revokeSession(sessionId: string): Promise<void>;
  getAuthRateLimit(keyHash: string): Promise<AuthRateLimitRecord | null>;
  saveAuthRateLimit(record: AuthRateLimitRecord): Promise<void>;
  deleteAuthRateLimit(keyHash: string): Promise<void>;
  clearAuthRateLimits(scope?: AuthRateLimitScope): Promise<number>;
  getSettings(): Promise<SystemSettings>;
  saveSettings(settings: SystemSettings): Promise<void>;

  // Reserved Numbers & Permanent Vehicle Registration Registry
  isCertNumberReserved(certNumber: string): Promise<boolean>;
  isScrappingRegReserved(regNumber: string): Promise<boolean>;
  hasCertificateWithCertNumber?(certNumber: string): Promise<boolean>;
  hasCertificateWithScrappingReg?(regNumber: string): Promise<boolean>;
  getReservedCounts(): Promise<{ certCount: number; regCount: number }>;
  getAllReservedNumbers(): Promise<{
    certNumbers: ReservedCertNumberRecord[];
    regNumbers: ReservedRegNumberRecord[];
  }>;
  getVehicleRegistrationRecord(
    normalizedReg: string
  ): Promise<VehicleRegistrationRegistryRecord | null>;
  getAllVehicleRegistrationRecords(): Promise<VehicleRegistrationRegistryRecord[]>;
  findCertificatesByNormalizedVehicleReg(normalizedReg: string): Promise<CertificateRecord[]>;

  // Idempotency
  getIdempotencyRecord(key: string): Promise<IdempotencyRecord | null>;

  // Atomic Certificate Creation
  createCertificateAtomic(params: {
    certificate: CertificateRecord;
    idempotencyKey: string;
    requestFingerprint?: string;
    auditLog: AuditLogEntry;
    initialVersionDoc?: CertificateVersionDocument;
    vehicleRegistrationOverride?: {
      existingPrimary?: {
        certificateId: string;
        certificateNumber: string;
        brand: CertificateBrand;
        ownerName: string;
        issueDate: string;
        displayRegNumber: string;
        registeredAt: string;
      };
      approvedBy: string;
      reason: string;
      approvedAt: string;
    };
  }): Promise<CertificateRecord>;

  // Append-Only Certificate Version History
  appendCertificateVersion(versionDoc: CertificateVersionDocument): Promise<void>;
  getCertificateVersions(certificateId: string): Promise<CertificateVersionDocument[]>;
  getAllCertificateVersions(): Promise<CertificateVersionDocument[]>;

  // Certificate Reads & Mutations
  getCertificateById(id: string): Promise<CertificateRecord | null>;
  getCertificateByNumber(certNumber: string): Promise<CertificateRecord | null>;
  getRecentActiveCertificates(limit: number): Promise<CertificateRecord[]>;
  getAllCertificates(): Promise<CertificateRecord[]>;
  saveCertificate(cert: CertificateRecord): Promise<void>;
  permanentlyDeleteCertificate(id: string): Promise<void>;

  // Audit Logs
  addAuditLog(entry: AuditLogEntry): Promise<void>;
  getAuditLogs(limit?: number): Promise<AuditLogEntry[]>;

  // Backups
  createBackup(createdBy: string, trigger: BackupSnapshot['trigger']): Promise<BackupSnapshot>;
  listBackups(): Promise<BackupSnapshot[]>;
  getBackupDownload(backupId: string): Promise<{
    filename: string;
    sha256Checksum: string;
    payloadJson: string;
  }>;
  dryRunRestoreBackup(backupId: string): Promise<BackupDryRunResult>;
  restoreBackup(
    backupId: string,
    actor: string
  ): Promise<{ restoredCount: number; safetyBackupId: string }>;

  // Drive Sync Logs
  addDriveSyncLog(log: DriveSyncLog): Promise<void>;
  getDriveSyncLogs(limit?: number): Promise<DriveSyncLog[]>;

  // System Errors
  addSystemError(err: SystemErrorLog): Promise<void>;
  getSystemErrors(limit?: number): Promise<SystemErrorLog[]>;
}

// ============================================================================
// Backup Gzip Chunking & Completeness Helpers (Shared by Supabase & Staging)
// ============================================================================
export const BACKUP_CHUNK_MAX_CHARS = 450_000;

export function encodeBackupPayloadChunks(
  payloadJson: string,
  maxChunkChars = BACKUP_CHUNK_MAX_CHARS
): { chunks: string[]; compressedBytes: number } {
  const compressed = gzipSync(Buffer.from(payloadJson, 'utf8'));
  const b64 = compressed.toString('base64');
  const chunks: string[] = [];
  for (let i = 0; i < b64.length; i += maxChunkChars) {
    chunks.push(b64.slice(i, i + maxChunkChars));
  }
  if (chunks.length === 0) {
    chunks.push('');
  }
  return { chunks, compressedBytes: compressed.length };
}

export function decodeBackupPayloadChunks(chunks: string[]): string {
  const b64 = chunks.join('');
  const compressed = Buffer.from(b64, 'base64');
  return gunzipSync(compressed).toString('utf8');
}

export function verifyBackupPayloadCompleteness(
  payloadJson: string,
  expected: {
    certificates: CertificateRecord[];
    reservedCertCount: number;
    reservedRegCount: number;
    vehicleRegCount: number;
    certificateVersionCount: number;
  }
): { ok: true } | { ok: false; reason: string } {
  let parsed: {
    certificates?: CertificateRecord[];
    reservedCertNumbers?: unknown[];
    reservedRegNumbers?: unknown[];
    vehicleRegistrationRegistry?: unknown[];
    certificateVersions?: unknown[];
    pdfReferences?: unknown[];
  };
  try {
    parsed = JSON.parse(payloadJson) as typeof parsed;
  } catch {
    return { ok: false, reason: 'read_back_json_parse_failed' };
  }
  if (!Array.isArray(parsed.certificates) || parsed.certificates.length !== expected.certificates.length) {
    return {
      ok: false,
      reason: `certificate_count_mismatch_${parsed.certificates?.length ?? 'missing'}_vs_${expected.certificates.length}`,
    };
  }
  if (!Array.isArray(parsed.reservedCertNumbers) || parsed.reservedCertNumbers.length !== expected.reservedCertCount) {
    return { ok: false, reason: 'reserved_cert_number_count_mismatch' };
  }
  if (!Array.isArray(parsed.reservedRegNumbers) || parsed.reservedRegNumbers.length !== expected.reservedRegCount) {
    return { ok: false, reason: 'reserved_reg_number_count_mismatch' };
  }
  if (
    !Array.isArray(parsed.vehicleRegistrationRegistry) ||
    parsed.vehicleRegistrationRegistry.length !== expected.vehicleRegCount
  ) {
    return { ok: false, reason: 'vehicle_registration_registry_count_mismatch' };
  }
  if (
    !Array.isArray(parsed.certificateVersions) ||
    parsed.certificateVersions.length !== expected.certificateVersionCount
  ) {
    return { ok: false, reason: 'historical_versions_count_mismatch' };
  }
  if (!Array.isArray(parsed.pdfReferences) || parsed.pdfReferences.length !== expected.certificates.length) {
    return { ok: false, reason: 'pdf_references_count_mismatch' };
  }
  const expectedHashes = new Map(expected.certificates.map((c) => [c.id, c.canonicalHash]));
  for (const cert of parsed.certificates) {
    const expHash = expectedHashes.get(cert.id);
    if (!expHash || cert.canonicalHash !== expHash) {
      return { ok: false, reason: `integrity_hash_mismatch_on_${cert.id}` };
    }
  }
  return { ok: true };
}

// ============================================================================
// 1. ISOLATED STAGING / TEST MEMORY STORE (NEVER USED IN PRODUCTION)
// ============================================================================
export class StagingMemoryStore implements RegistryStore {
  readonly mode = 'staging_memory' as const;
  readonly databaseHost = null;
  readonly databaseSchema = null;

  private credentials: StoredCredentials | null = null;
  private sessions = new Map<string, StoredSession>();
  private authRateLimits = new Map<string, AuthRateLimitRecord>();
  private settings: SystemSettings = { ...DEFAULT_SETTINGS };
  private certificates = new Map<string, CertificateRecord>();
  private certificateVersions = new Map<string, CertificateVersionDocument>();
  private reservedCertNumbers = new Map<string, ReservedCertNumberRecord>();
  private reservedRegNumbers = new Map<string, ReservedRegNumberRecord>();
  private vehicleRegistrationRegistry = new Map<string, VehicleRegistrationRegistryRecord>();
  private idempotencyKeys = new Map<string, IdempotencyRecord>();
  private auditLogs: AuditLogEntry[] = [];
  private backups = new Map<string, StoredBackupDocument>();
  private driveSyncLogs: DriveSyncLog[] = [];
  private systemErrors: SystemErrorLog[] = [];

  private certSeqParivahan = 1000001;
  private certSeqScrapRoute = 1000001;
  private regSeqParivahan = 100001;
  private regSeqScrapRoute = 100001;

  private txChain: Promise<unknown> = Promise.resolve();

  private runAtomic<T>(fn: () => T): Promise<T> {
    const next = this.txChain.then(() => fn());
    this.txChain = next.catch(() => undefined);
    return next;
  }

  private formatNumbers(
    brand: CertificateBrand,
    yy: string,
    certSeq: number,
    regSeq: number
  ): CandidateNumbers {
    const safeYy = /^\d{2}$/.test(yy) ? yy : String(new Date().getUTCFullYear()).slice(-2);
    if (brand === 'scrap_route') {
      return {
        brand,
        certificateNumber: `SR/${safeYy}/R${String(certSeq).padStart(7, '0')}`,
        scrappingRegNumber: `SR-REG-${String(regSeq).padStart(6, '0')}`,
        issueYearShort: safeYy,
      };
    }
    return {
      brand,
      certificateNumber: `PS/${safeYy}/R${String(certSeq).padStart(7, '0')}`,
      scrappingRegNumber: `REG-C${String(regSeq).padStart(6, '0')}`,
      issueYearShort: safeYy,
    };
  }

  async ping(): Promise<{ ok: boolean; latencyMs: number; message: string }> {
    return {
      ok: true,
      latencyMs: 1,
      message:
        'Isolated local staging memory active (zero historical data). Set SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, SUPABASE_DB_SCHEMA=public and REQUIRE_SUPABASE=true in production.',
    };
  }

  async peekNextCandidateNumbers(
    issueYearShort: string,
    brand: CertificateBrand = 'parivahan'
  ): Promise<CandidateNumbers> {
    if (brand === 'scrap_route') {
      return this.formatNumbers(brand, issueYearShort, this.certSeqScrapRoute, this.regSeqScrapRoute);
    }
    return this.formatNumbers(brand, issueYearShort, this.certSeqParivahan, this.regSeqParivahan);
  }

  async allocateNextCertificateNumbers(
    issueYearShort: string,
    brand: CertificateBrand = 'parivahan'
  ): Promise<CandidateNumbers> {
    return this.runAtomic(() => {
      if (brand === 'scrap_route') {
        const res = this.formatNumbers(
          brand,
          issueYearShort,
          this.certSeqScrapRoute,
          this.regSeqScrapRoute
        );
        this.certSeqScrapRoute += 1;
        this.regSeqScrapRoute += 1;
        return res;
      }
      const res = this.formatNumbers(
        brand,
        issueYearShort,
        this.certSeqParivahan,
        this.regSeqParivahan
      );
      this.certSeqParivahan += 1;
      this.regSeqParivahan += 1;
      return res;
    });
  }

  async getCredentials(): Promise<StoredCredentials | null> {
    return this.credentials ? { ...this.credentials } : null;
  }

  async saveCredentials(creds: StoredCredentials): Promise<void> {
    this.credentials = { ...creds };
  }

  async createCredentialsIfAbsent(creds: StoredCredentials): Promise<boolean> {
    return this.runAtomic(() => {
      if (this.credentials !== null) return false;
      this.credentials = { ...creds };
      return true;
    });
  }

  async createSession(session: StoredSession): Promise<void> {
    this.sessions.set(session.id, { ...session });
  }

  async getSession(sessionId: string): Promise<StoredSession | null> {
    const found = this.sessions.get(sessionId);
    return found ? { ...found } : null;
  }

  async updateSessionScrapRouteAuth(
    sessionId: string,
    authorizedUntil: number | null
  ): Promise<void> {
    const existing = this.sessions.get(sessionId);
    if (!existing) return;
    const updated: StoredSession = { ...existing };
    if (authorizedUntil === null) {
      delete updated.scrapRouteAuthorizedUntil;
    } else {
      updated.scrapRouteAuthorizedUntil = authorizedUntil;
    }
    this.sessions.set(sessionId, updated);
  }

  async revokeSession(sessionId: string): Promise<void> {
    const existing = this.sessions.get(sessionId);
    if (!existing) return;
    this.sessions.set(sessionId, {
      ...existing,
      revoked: true,
      revokedAt: new Date().toISOString(),
    });
  }

  async getAuthRateLimit(keyHash: string): Promise<AuthRateLimitRecord | null> {
    const found = this.authRateLimits.get(keyHash);
    return found ? structuredClone(found) : null;
  }

  async saveAuthRateLimit(record: AuthRateLimitRecord): Promise<void> {
    this.authRateLimits.set(record.keyHash, structuredClone(record));
  }

  async deleteAuthRateLimit(keyHash: string): Promise<void> {
    this.authRateLimits.delete(keyHash);
  }

  async clearAuthRateLimits(scope?: AuthRateLimitScope): Promise<number> {
    if (!scope) {
      const count = this.authRateLimits.size;
      this.authRateLimits.clear();
      return count;
    }
    let cleared = 0;
    for (const [k, v] of Array.from(this.authRateLimits.entries())) {
      if (v.scope === scope) {
        this.authRateLimits.delete(k);
        cleared += 1;
      }
    }
    return cleared;
  }

  async getSettings(): Promise<SystemSettings> {
    return {
      ...this.settings,
      publicDomain: this.settings.publicDomain || process.env.PUBLIC_APP_URL?.trim() || '',
    };
  }

  async saveSettings(settings: SystemSettings): Promise<void> {
    this.settings = { ...settings };
  }

  async isCertNumberReserved(certNumber: string): Promise<boolean> {
    return this.reservedCertNumbers.has(certNumber.trim().toUpperCase());
  }

  async isScrappingRegReserved(regNumber: string): Promise<boolean> {
    return this.reservedRegNumbers.has(regNumber.trim().toUpperCase());
  }

  async hasCertificateWithCertNumber(certNumber: string): Promise<boolean> {
    const target = certNumber.trim().toUpperCase();
    for (const cert of this.certificates.values()) {
      if (cert.certificateNumber.toUpperCase() === target) {
        return true;
      }
    }
    return false;
  }

  async hasCertificateWithScrappingReg(regNumber: string): Promise<boolean> {
    const target = regNumber.trim().toUpperCase();
    for (const cert of this.certificates.values()) {
      if (cert.scrappingRegNumber.toUpperCase() === target) {
        return true;
      }
    }
    return false;
  }

  async getReservedCounts(): Promise<{ certCount: number; regCount: number }> {
    return {
      certCount: this.reservedCertNumbers.size,
      regCount: this.reservedRegNumbers.size,
    };
  }

  async getAllReservedNumbers(): Promise<{
    certNumbers: ReservedCertNumberRecord[];
    regNumbers: ReservedRegNumberRecord[];
  }> {
    return {
      certNumbers: Array.from(this.reservedCertNumbers.values()).map((r) => ({ ...r })),
      regNumbers: Array.from(this.reservedRegNumbers.values()).map((r) => ({ ...r })),
    };
  }

  async getVehicleRegistrationRecord(
    normalizedReg: string
  ): Promise<VehicleRegistrationRegistryRecord | null> {
    const key = normalizeVehicleRegNumber(normalizedReg);
    const found = key ? this.vehicleRegistrationRegistry.get(key) : undefined;
    return found ? structuredClone(found) : null;
  }

  async getAllVehicleRegistrationRecords(): Promise<VehicleRegistrationRegistryRecord[]> {
    return Array.from(this.vehicleRegistrationRegistry.values()).map((r) => structuredClone(r));
  }

  async findCertificatesByNormalizedVehicleReg(
    normalizedReg: string
  ): Promise<CertificateRecord[]> {
    const key = normalizeVehicleRegNumber(normalizedReg);
    if (!key) return [];
    return Array.from(this.certificates.values())
      .filter((c) => (c.normalizedVehicleRegNumber || normalizeVehicleRegNumber(c.vehicleRegNumber)) === key)
      .map((c) => structuredClone(c));
  }

  async getIdempotencyRecord(key: string): Promise<IdempotencyRecord | null> {
    const found = this.idempotencyKeys.get(key);
    return found ? { ...found } : null;
  }

  async createCertificateAtomic(
    params: Parameters<RegistryStore['createCertificateAtomic']>[0]
  ): Promise<CertificateRecord> {
    return this.runAtomic(() => {
      const existingIdemp = this.idempotencyKeys.get(params.idempotencyKey);
      if (existingIdemp) {
        if (
          existingIdemp.requestFingerprint &&
          params.requestFingerprint &&
          !timingSafeStringEqual(existingIdemp.requestFingerprint, params.requestFingerprint)
        ) {
          const err = new Error('Idempotency key was already used for a different certificate payload.');
          (err as NodeJS.ErrnoException).code = 'IDEMPOTENCY_PAYLOAD_MISMATCH';
          throw err;
        }
        const existingCert = this.certificates.get(existingIdemp.certificateId);
        if (
          existingCert &&
          existingCert.certificateNumber.toUpperCase() ===
            existingIdemp.certificateNumber.toUpperCase()
        ) {
          return structuredClone(existingCert);
        }
      }

      const certNo = params.certificate.certificateNumber.toUpperCase();
      const regNo = params.certificate.scrappingRegNumber.toUpperCase();
      const brand = resolveCertificateBrand(params.certificate);
      const normalizedVehReg =
        params.certificate.normalizedVehicleRegNumber ||
        normalizeVehicleRegNumber(params.certificate.vehicleRegNumber);

      if (this.certificates.has(params.certificate.id)) {
        const err = new Error(`Certificate ID already exists: ${params.certificate.id}`);
        (err as NodeJS.ErrnoException).code = 'NUMBER_COLLISION';
        throw err;
      }
      if (this.reservedCertNumbers.has(certNo)) {
        const err = new Error(`Certificate number collision: ${certNo}`);
        (err as NodeJS.ErrnoException).code = 'NUMBER_COLLISION';
        throw err;
      }
      if (this.reservedRegNumbers.has(regNo)) {
        const err = new Error(`Scrapping registration number collision: ${regNo}`);
        (err as NodeJS.ErrnoException).code = 'NUMBER_COLLISION';
        throw err;
      }
      if (normalizedVehReg && !params.vehicleRegistrationOverride) {
        if (this.vehicleRegistrationRegistry.has(normalizedVehReg)) {
          const err = new Error(
            `Vehicle registration number already exists in permanent registry: ${normalizedVehReg}`
          );
          (err as NodeJS.ErrnoException).code = 'DUPLICATE_VEHICLE_REGISTRATION';
          throw err;
        }
      }

      const stored = structuredClone(params.certificate);
      this.certificates.set(stored.id, stored);
      this.reservedCertNumbers.set(certNo, {
        certificateNumber: certNo,
        brand,
        status: 'ISSUED',
        reservedAt: stored.createdAt,
        issuedAt: stored.createdAt,
        certificateId: stored.id,
      });
      this.reservedRegNumbers.set(regNo, {
        scrappingRegNumber: regNo,
        brand,
        status: 'ISSUED',
        reservedAt: stored.createdAt,
        issuedAt: stored.createdAt,
        certificateId: stored.id,
      });

      if (normalizedVehReg) {
        const existingVehReg = this.vehicleRegistrationRegistry.get(normalizedVehReg);
        if (existingVehReg && params.vehicleRegistrationOverride) {
          this.vehicleRegistrationRegistry.set(normalizedVehReg, {
            ...existingVehReg,
            exceptionCertificateIds: [
              ...(existingVehReg.exceptionCertificateIds ?? []),
              stored.id,
            ],
            exceptionHistory: [
              ...(existingVehReg.exceptionHistory ?? []),
              {
                certificateId: stored.id,
                certificateNumber: certNo,
                brand,
                ownerName: stored.ownerName,
                approvedBy: params.vehicleRegistrationOverride.approvedBy,
                reason: params.vehicleRegistrationOverride.reason,
                approvedAt: params.vehicleRegistrationOverride.approvedAt,
              },
            ],
          });
        } else if (!existingVehReg && params.vehicleRegistrationOverride?.existingPrimary) {
          const p = params.vehicleRegistrationOverride.existingPrimary;
          this.vehicleRegistrationRegistry.set(normalizedVehReg, {
            normalizedRegNumber: normalizedVehReg,
            displayRegNumber: p.displayRegNumber,
            certificateId: p.certificateId,
            certificateNumber: p.certificateNumber,
            brand: p.brand,
            ownerName: p.ownerName,
            issueDate: p.issueDate,
            registeredAt: p.registeredAt,
            exceptionCertificateIds: [stored.id],
            exceptionHistory: [
              {
                certificateId: stored.id,
                certificateNumber: certNo,
                brand,
                ownerName: stored.ownerName,
                approvedBy: params.vehicleRegistrationOverride.approvedBy,
                reason: params.vehicleRegistrationOverride.reason,
                approvedAt: params.vehicleRegistrationOverride.approvedAt,
              },
            ],
          });
        } else if (!existingVehReg) {
          this.vehicleRegistrationRegistry.set(normalizedVehReg, {
            normalizedRegNumber: normalizedVehReg,
            displayRegNumber: stored.vehicleRegNumber,
            certificateId: stored.id,
            certificateNumber: certNo,
            brand,
            ownerName: stored.ownerName,
            issueDate: stored.issueDate,
            registeredAt: stored.createdAt,
          });
        }
      }

      this.idempotencyKeys.set(params.idempotencyKey, {
        key: params.idempotencyKey,
        certificateId: stored.id,
        certificateNumber: certNo,
        ...(params.requestFingerprint ? { requestFingerprint: params.requestFingerprint } : {}),
        createdAt: stored.createdAt,
      });
      if (params.initialVersionDoc) {
        this.certificateVersions.set(
          params.initialVersionDoc.id,
          structuredClone(params.initialVersionDoc)
        );
      }
      this.auditLogs.unshift(structuredClone(params.auditLog));
      return structuredClone(stored);
    });
  }

  async appendCertificateVersion(versionDoc: CertificateVersionDocument): Promise<void> {
    if (this.certificateVersions.has(versionDoc.id)) {
      throw new Error(`Immutable certificate version already exists: ${versionDoc.id}`);
    }
    this.certificateVersions.set(versionDoc.id, structuredClone(versionDoc));
  }

  async getCertificateVersions(certificateId: string): Promise<CertificateVersionDocument[]> {
    return Array.from(this.certificateVersions.values())
      .filter((v) => v.certificateId === certificateId)
      .sort((a, b) => b.version - a.version || b.recordedAt.localeCompare(a.recordedAt))
      .map((v) => structuredClone(v));
  }

  async getAllCertificateVersions(): Promise<CertificateVersionDocument[]> {
    return Array.from(this.certificateVersions.values()).map((v) => structuredClone(v));
  }

  importBackupIntoStaging(payloadJson: string): { restoredCount: number } {
    const parsed = JSON.parse(payloadJson) as {
      certificates?: CertificateRecord[];
      reservedCertNumbers?: ReservedCertNumberRecord[];
      reservedRegNumbers?: ReservedRegNumberRecord[];
      vehicleRegistrationRegistry?: VehicleRegistrationRegistryRecord[];
      certificateVersions?: CertificateVersionDocument[];
      auditLogs?: AuditLogEntry[];
      settings?: SystemSettings;
    };
    this.certificates.clear();
    this.reservedCertNumbers.clear();
    this.reservedRegNumbers.clear();
    this.vehicleRegistrationRegistry.clear();
    this.certificateVersions.clear();
    this.auditLogs = [];

    const certs = parsed.certificates ?? [];
    for (const cert of certs) {
      this.certificates.set(cert.id, structuredClone(cert));
    }
    for (const r of parsed.reservedCertNumbers ?? []) {
      this.reservedCertNumbers.set(r.certificateNumber.toUpperCase(), structuredClone(r));
    }
    for (const r of parsed.reservedRegNumbers ?? []) {
      this.reservedRegNumbers.set(r.scrappingRegNumber.toUpperCase(), structuredClone(r));
    }
    for (const vr of parsed.vehicleRegistrationRegistry ?? []) {
      this.vehicleRegistrationRegistry.set(
        normalizeVehicleRegNumber(vr.normalizedRegNumber || vr.displayRegNumber),
        structuredClone(vr)
      );
    }
    for (const v of parsed.certificateVersions ?? []) {
      this.certificateVersions.set(v.id, structuredClone(v));
    }
    for (const log of parsed.auditLogs ?? []) {
      this.auditLogs.push(structuredClone(log));
    }
    if (parsed.settings) {
      this.settings = structuredClone(parsed.settings);
    }
    return { restoredCount: certs.length };
  }

  async getCertificateById(id: string): Promise<CertificateRecord | null> {
    const found = this.certificates.get(id);
    return found ? structuredClone(found) : null;
  }

  async getCertificateByNumber(certNumber: string): Promise<CertificateRecord | null> {
    const target = certNumber.trim().toUpperCase();
    for (const cert of this.certificates.values()) {
      if (cert.certificateNumber.toUpperCase() === target) {
        return structuredClone(cert);
      }
    }
    return null;
  }

  async getRecentActiveCertificates(limit: number): Promise<CertificateRecord[]> {
    const capped = Math.min(Math.max(1, limit), 5);
    return Array.from(this.certificates.values())
      .filter((c) => c.status !== 'SOFT_DELETED')
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
      .slice(0, capped)
      .map((c) => structuredClone(c));
  }

  async getAllCertificates(): Promise<CertificateRecord[]> {
    return Array.from(this.certificates.values())
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
      .map((c) => structuredClone(c));
  }

  async saveCertificate(cert: CertificateRecord): Promise<void> {
    this.certificates.set(cert.id, structuredClone(cert));
  }

  async permanentlyDeleteCertificate(id: string): Promise<void> {
    this.certificates.delete(id);
  }

  async addAuditLog(entry: AuditLogEntry): Promise<void> {
    this.auditLogs.unshift(structuredClone(entry));
    if (this.auditLogs.length > 2000) this.auditLogs.length = 2000;
  }

  async getAuditLogs(limit = 200): Promise<AuditLogEntry[]> {
    return this.auditLogs.slice(0, Math.min(limit, 500)).map((a) => structuredClone(a));
  }

  async createBackup(
    createdBy: string,
    trigger: BackupSnapshot['trigger']
  ): Promise<BackupSnapshot> {
    const certs = await this.getAllCertificates();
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
      reservedCertNumbers: Array.from(this.reservedCertNumbers.values()),
      reservedRegNumbers: Array.from(this.reservedRegNumbers.values()),
      vehicleRegistrationRegistry: Array.from(this.vehicleRegistrationRegistry.values()),
      certificateVersions: Array.from(this.certificateVersions.values()),
      auditLogs: this.auditLogs.slice(0, 500),
      pdfReferences,
      settings: this.settings,
    };
    const payloadJson = JSON.stringify(payloadObj);
    const sha256Checksum = computeSha256(payloadJson);
    const doc: StoredBackupDocument = {
      id: generateRecordId('bkp'),
      createdAt: payloadObj.exportedAt,
      createdBy,
      trigger,
      certificateCount: certs.length,
      reservedCertCount: this.reservedCertNumbers.size,
      reservedRegCount: this.reservedRegNumbers.size,
      auditLogCount: this.auditLogs.length,
      sha256Checksum,
      verified: false,
      sizeBytes: Buffer.byteLength(payloadJson, 'utf8'),
      storageTarget: 'Staging Memory Snapshot (Configure Supabase for Production)',
      payloadJson,
    };
    this.backups.set(doc.id, doc);
    const readBack = this.backups.get(doc.id);
    const shaOk = Boolean(readBack && computeSha256(readBack.payloadJson) === sha256Checksum);
    const completeness = readBack
      ? verifyBackupPayloadCompleteness(readBack.payloadJson, {
          certificates: certs,
          reservedCertCount: this.reservedCertNumbers.size,
          reservedRegCount: this.reservedRegNumbers.size,
          vehicleRegCount: this.vehicleRegistrationRegistry.size,
          certificateVersionCount: this.certificateVersions.size,
        })
      : { ok: false as const, reason: 'missing_read_back' };
    if (!shaOk || !completeness.ok) {
      this.backups.delete(doc.id);
      throw new Error('Backup post-write verification failed.');
    }
    doc.verified = true;
    const { payloadJson: _omitted, ...meta } = doc;
    return meta;
  }

  async listBackups(): Promise<BackupSnapshot[]> {
    return Array.from(this.backups.values())
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
      .map(({ payloadJson: _omitted, ...meta }) => meta);
  }

  async getBackupDownload(backupId: string): Promise<{
    filename: string;
    sha256Checksum: string;
    payloadJson: string;
  }> {
    const doc = this.backups.get(backupId);
    if (!doc) throw new Error('Backup snapshot not found');
    return {
      filename: `parivahan_backup_${doc.id}.json`,
      sha256Checksum: doc.sha256Checksum,
      payloadJson: doc.payloadJson,
    };
  }

  async dryRunRestoreBackup(backupId: string): Promise<BackupDryRunResult> {
    const doc = this.backups.get(backupId);
    if (!doc) throw new Error('Backup snapshot not found');
    const computedChecksum = computeSha256(doc.payloadJson);
    const checksumValid = computedChecksum === doc.sha256Checksum;
    const parsed = JSON.parse(doc.payloadJson) as { certificates?: CertificateRecord[] };
    const snapCerts = parsed.certificates ?? [];
    const snapIds = new Set(snapCerts.map((c) => c.id));
    const currentCerts = Array.from(this.certificates.values());
    const onlyInCurrent = currentCerts.filter((c) => !snapIds.has(c.id)).length;
    return {
      backupId,
      checksumValid,
      computedChecksum,
      storedChecksum: doc.sha256Checksum,
      currentCertificateCount: currentCerts.length,
      snapshotCertificateCount: snapCerts.length,
      certificatesToRestore: snapCerts.length,
      certificatesOnlyInCurrent: onlyInCurrent,
      reservedNumbersPreserved: this.reservedCertNumbers.size + this.reservedRegNumbers.size,
      safeToRestore: checksumValid,
      warnings: checksumValid ? [] : ['SHA-256 checksum mismatch!'],
    };
  }

  async restoreBackup(
    backupId: string,
    actor: string
  ): Promise<{ restoredCount: number; safetyBackupId: string }> {
    const dryRun = await this.dryRunRestoreBackup(backupId);
    if (!dryRun.checksumValid) {
      throw new Error('Cannot restore corrupted backup: SHA-256 verification failed');
    }
    const safetyBackup = await this.createBackup(actor, 'PRE_RESTORE_SAFETY');
    const doc = this.backups.get(backupId)!;
    const parsed = JSON.parse(doc.payloadJson) as {
      certificates: CertificateRecord[];
      reservedCertNumbers: ReservedCertNumberRecord[];
      reservedRegNumbers: ReservedRegNumberRecord[];
      vehicleRegistrationRegistry?: VehicleRegistrationRegistryRecord[];
      certificateVersions?: CertificateVersionDocument[];
    };
    this.certificates.clear();
    for (const cert of parsed.certificates) {
      this.certificates.set(cert.id, structuredClone(cert));
    }
    for (const r of parsed.reservedCertNumbers) {
      this.reservedCertNumbers.set(r.certificateNumber.toUpperCase(), r);
    }
    for (const r of parsed.reservedRegNumbers) {
      this.reservedRegNumbers.set(r.scrappingRegNumber.toUpperCase(), r);
    }
    for (const vr of parsed.vehicleRegistrationRegistry ?? []) {
      const key = normalizeVehicleRegNumber(vr.normalizedRegNumber || vr.displayRegNumber);
      if (key && !this.vehicleRegistrationRegistry.has(key)) {
        this.vehicleRegistrationRegistry.set(key, structuredClone(vr));
      }
    }
    for (const v of parsed.certificateVersions ?? []) {
      if (!this.certificateVersions.has(v.id)) {
        this.certificateVersions.set(v.id, structuredClone(v));
      }
    }
    return {
      restoredCount: parsed.certificates.length,
      safetyBackupId: safetyBackup.id,
    };
  }

  async addDriveSyncLog(log: DriveSyncLog): Promise<void> {
    this.driveSyncLogs.unshift(structuredClone(log));
    if (this.driveSyncLogs.length > 500) this.driveSyncLogs.length = 500;
  }

  async getDriveSyncLogs(limit = 100): Promise<DriveSyncLog[]> {
    return this.driveSyncLogs.slice(0, limit).map((l) => structuredClone(l));
  }

  async addSystemError(err: SystemErrorLog): Promise<void> {
    this.systemErrors.unshift(structuredClone(err));
    if (this.systemErrors.length > 300) this.systemErrors.length = 300;
  }

  async getSystemErrors(limit = 100): Promise<SystemErrorLog[]> {
    return this.systemErrors.slice(0, limit).map((e) => structuredClone(e));
  }
}

// ============================================================================
// 2. FAIL-CLOSED PRODUCTION GUARD (Blocks in-memory fallback when SUPABASE_*
//    env vars are missing in production or when REQUIRE_SUPABASE=true)
// ============================================================================
class UnconfiguredSupabaseStore implements RegistryStore {
  readonly mode = 'supabase_unconfigured' as const;
  readonly databaseHost = null;
  readonly databaseSchema = null;
  readonly missingEnvVars: string[];

  constructor(missingEnvVars: string[]) {
    this.missingEnvVars = missingEnvVars;
  }

  private fail(): never {
    const err = new Error(
      `Production Supabase PostgreSQL database is not configured. Set ${this.missingEnvVars.join(', ')} (plus SUPABASE_DB_SCHEMA=public and REQUIRE_SUPABASE=true) in your server environment variables.`
    );
    (err as NodeJS.ErrnoException).code = 'SUPABASE_UNCONFIGURED';
    throw err;
  }

  async ping() {
    return {
      ok: false,
      latencyMs: 0,
      message: `Missing required Supabase environment variables: ${this.missingEnvVars.join(', ')}`,
    };
  }
  async peekNextCandidateNumbers(): Promise<CandidateNumbers> { return this.fail(); }
  async allocateNextCertificateNumbers(): Promise<CandidateNumbers> { return this.fail(); }
  async getCredentials() { return null; }
  async saveCredentials() { this.fail(); }
  async createCredentialsIfAbsent(): Promise<boolean> { this.fail(); }
  async createSession() { this.fail(); }
  async getSession() { return null; }
  async updateSessionScrapRouteAuth() { /* no-op while unconfigured */ }
  async revokeSession() { /* no-op while unconfigured */ }
  async getAuthRateLimit() { return null; }
  async saveAuthRateLimit() { /* no-op while unconfigured */ }
  async deleteAuthRateLimit() { /* no-op while unconfigured */ }
  async clearAuthRateLimits() { return 0; }
  async getSettings() {
    return {
      ...DEFAULT_SETTINGS,
      publicDomain: process.env.PUBLIC_APP_URL?.trim() || '',
    };
  }
  async saveSettings() { this.fail(); }
  async isCertNumberReserved(): Promise<boolean> { return this.fail(); }
  async isScrappingRegReserved(): Promise<boolean> { return this.fail(); }
  async hasCertificateWithCertNumber(): Promise<boolean> { return this.fail(); }
  async hasCertificateWithScrappingReg(): Promise<boolean> { return this.fail(); }
  async getReservedCounts() { return { certCount: 0, regCount: 0 }; }
  async getAllReservedNumbers() { return this.fail(); }
  async getVehicleRegistrationRecord(): Promise<VehicleRegistrationRegistryRecord | null> { return this.fail(); }
  async getAllVehicleRegistrationRecords(): Promise<VehicleRegistrationRegistryRecord[]> { return this.fail(); }
  async findCertificatesByNormalizedVehicleReg(): Promise<CertificateRecord[]> { return this.fail(); }
  async getIdempotencyRecord(): Promise<IdempotencyRecord | null> { return this.fail(); }
  async createCertificateAtomic(): Promise<CertificateRecord> { return this.fail(); }
  async appendCertificateVersion() { this.fail(); }
  async getCertificateVersions(): Promise<CertificateVersionDocument[]> { return this.fail(); }
  async getAllCertificateVersions(): Promise<CertificateVersionDocument[]> { return this.fail(); }
  async getCertificateById(): Promise<CertificateRecord | null> { return this.fail(); }
  async getCertificateByNumber(): Promise<CertificateRecord | null> { return this.fail(); }
  async getRecentActiveCertificates(): Promise<CertificateRecord[]> { return this.fail(); }
  async getAllCertificates(): Promise<CertificateRecord[]> { return this.fail(); }
  async saveCertificate() { this.fail(); }
  async permanentlyDeleteCertificate() { this.fail(); }
  async addAuditLog() { /* no-op while unconfigured */ }
  async getAuditLogs() { return []; }
  async createBackup(): Promise<BackupSnapshot> { return this.fail(); }
  async listBackups() { return []; }
  async getBackupDownload(): Promise<{ filename: string; sha256Checksum: string; payloadJson: string }> { return this.fail(); }
  async dryRunRestoreBackup(): Promise<BackupDryRunResult> { return this.fail(); }
  async restoreBackup(): Promise<{ restoredCount: number; safetyBackupId: string }> { return this.fail(); }
  async addDriveSyncLog() { /* no-op while unconfigured */ }
  async getDriveSyncLogs() { return []; }
  async addSystemError() { /* no-op while unconfigured */ }
  async getSystemErrors() { return []; }
}

let singletonStore: RegistryStore | null = null;

export function resetStoreForTesting(): void {
  singletonStore = null;
}

export function getStore(): RegistryStore {
  if (singletonStore) return singletonStore;

  const url = normalizeSupabaseEnvValue(process.env.SUPABASE_URL);
  const serviceRoleKey = normalizeSupabaseEnvValue(process.env.SUPABASE_SERVICE_ROLE_KEY);
  const schema = normalizeSupabaseEnvValue(process.env.SUPABASE_DB_SCHEMA) || 'public';

  if (url && serviceRoleKey) {
    singletonStore = new SupabaseStore({
      url,
      serviceRoleKey,
      schema,
    });
    return singletonStore;
  }

  // Strictly refuse to fall back to in-memory storage in production or when REQUIRE_SUPABASE=true
  const isProductionOrRequired =
    process.env.REQUIRE_SUPABASE === 'true' ||
    process.env.VERCEL === '1' ||
    process.env.NODE_ENV === 'production' ||
    Boolean(process.env.K_SERVICE && !process.env.K_SERVICE.startsWith('ais-dev-'));

  if (isProductionOrRequired) {
    const missing: string[] = [];
    if (!url) missing.push('SUPABASE_URL');
    if (!serviceRoleKey) missing.push('SUPABASE_SERVICE_ROLE_KEY');
    singletonStore = new UnconfiguredSupabaseStore(missing);
    return singletonStore;
  }

  // Local isolated dev preview / automated tests ONLY (never used in production)
  singletonStore = new StagingMemoryStore();
  return singletonStore;
}
