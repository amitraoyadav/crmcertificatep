import 'dotenv/config';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { SupabaseStore, normalizeSupabaseEnvValue } from '../src/server/supabaseStore.ts';
import type {
  ReservedCertNumberRecord,
  ReservedRegNumberRecord,
} from '../src/server/store.ts';
import {
  computeSha256,
  resolveCertificateBrand,
  verifyCertificateCanonicalHash,
} from '../src/server/crypto.ts';
import type {
  AuditLogEntry,
  CertificateRecord,
  CertificateVersionDocument,
  DriveSyncLog,
  SystemErrorLog,
  SystemSettings,
  VehicleRegistrationRegistryRecord,
} from '../src/shared/types.ts';

/**
 * Strictly READ-ONLY Off-Site Backup & Isolated Restore Verification Utility
 * for SCRAP ROOT / Parivahan Scrappers.
 *
 * Exports all non-secret application-level registry & operational tables
 * (with full pagination — NOT capped at 500) from the existing Supabase
 * PostgreSQL database to an external directory outside Supabase:
 *   - certificates
 *   - certificate_versions
 *   - reserved_certificate_numbers
 *   - reserved_scrapping_numbers
 *   - vehicle_registration_registry
 *   - audit_logs
 *   - idempotency_keys
 *   - drive_sync_logs
 *   - system_errors
 *   - settings
 *   - pdfReferences (metadata derived from certificates; PDF binaries are generated
 *     client-side on demand unless optional Google Drive archival is configured)
 *
 * Intentionally excluded for security (no secrets/password hashes in backup reports):
 *   - admins (contains scrypt password hashes; recover via Supabase PITR or server Secrets)
 *   - auth_sessions (transient active session records; rotated safely on recovery)
 *   - auth_rate_limits (transient lockout counters)
 *
 * Usage:
 *   BACKUP_OUTPUT_DIR=/path/outside/supabase BACKUP_ENCRYPTION_KEY=<64-hex> npx tsx scripts/offsite-backup.ts --require-encryption
 *   BACKUP_ENCRYPTION_KEY=<64-hex> npx tsx scripts/offsite-backup.ts --verify /path/to/scraproot_offsite_*.json.gz.enc
 */

export const EXCLUDED_SECURITY_TABLES = [
  'admins',
  'auth_sessions',
  'auth_rate_limits',
] as const;

export interface OffsiteBackupPayload {
  schemaVersion: number;
  exportedAt: string;
  source: string;
  note: string;
  excludedSecurityTables: readonly string[];
  counts: {
    certificates: number;
    reservedCertNumbers: number;
    reservedRegNumbers: number;
    vehicleRegistrationRegistry: number;
    certificateVersions: number;
    auditLogs: number;
    idempotencyKeys: number;
    driveSyncLogs: number;
    systemErrors: number;
  };
  certificates: CertificateRecord[];
  reservedCertNumbers: ReservedCertNumberRecord[];
  reservedRegNumbers: ReservedRegNumberRecord[];
  vehicleRegistrationRegistry: VehicleRegistrationRegistryRecord[];
  certificateVersions: CertificateVersionDocument[];
  auditLogs: AuditLogEntry[];
  idempotencyKeys: Array<{
    key: string;
    certificateId: string;
    certificateNumber: string;
    requestFingerprint?: string;
    createdAt: string;
  }>;
  driveSyncLogs: DriveSyncLog[];
  systemErrors: SystemErrorLog[];
  pdfReferences: Array<{
    certificateId: string;
    certificateNumber: string;
    brand: string;
    version: number;
    pdfStoragePath: string | null;
    pdfVersions: unknown[];
    driveFileId: string | null;
    driveSyncStatus: string;
  }>;
  settings: SystemSettings;
}

export interface OffsiteBackupManifest {
  filename: string;
  exportedAt: string;
  source: string;
  encrypted: boolean;
  cipher: 'aes-256-gcm' | 'none';
  uncompressedSha256: string;
  fileSha256: string;
  fileSizeBytes: number;
  excludedSecurityTables: readonly string[];
  counts: OffsiteBackupPayload['counts'];
}

export interface OffsiteVerifyResult {
  valid: boolean;
  filePath: string;
  manifestPath: string;
  encrypted: boolean;
  fileSha256Match: boolean;
  uncompressedSha256Match: boolean;
  countsMatch: boolean;
  uniqueIdsOk: boolean;
  uniqueCertNumbersOk: boolean;
  uniqueRegNumbersOk: boolean;
  uniqueQrTokensOk: boolean;
  canonicalHashMismatches: number;
  counts: OffsiteBackupPayload['counts'];
  errors: string[];
}

export function encryptBufferAes256Gcm(plaintext: Buffer, hexKey: string): Buffer {
  if (!/^[0-9a-fA-F]{64}$/.test(hexKey)) {
    throw new Error('BACKUP_ENCRYPTION_KEY must be a 64-character hexadecimal string.');
  }
  const key = Buffer.from(hexKey, 'hex');
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const authTag = cipher.getAuthTag();
  // Format: MAGIC(4) | IV(12) | TAG(16) | CIPHERTEXT
  return Buffer.concat([Buffer.from('SRB1', 'ascii'), iv, authTag, encrypted]);
}

export function decryptBufferAes256Gcm(blob: Buffer, hexKey: string): Buffer {
  if (!/^[0-9a-fA-F]{64}$/.test(hexKey)) {
    throw new Error('BACKUP_ENCRYPTION_KEY must be a 64-character hexadecimal string.');
  }
  if (blob.length < 32 || blob.subarray(0, 4).toString('ascii') !== 'SRB1') {
    throw new Error('Invalid encrypted backup header.');
  }
  const key = Buffer.from(hexKey, 'hex');
  const iv = blob.subarray(4, 16);
  const authTag = blob.subarray(16, 32);
  const ciphertext = blob.subarray(32);
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(authTag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}

export function writeOffsiteBackupArtifact(
  payloadObj: OffsiteBackupPayload,
  outDir: string,
  encKey: string
): { outPath: string; manifestPath: string; manifest: OffsiteBackupManifest } {
  const safeStamp = payloadObj.exportedAt.replace(/[:.]/g, '-');
  const jsonBuffer = Buffer.from(JSON.stringify(payloadObj), 'utf8');
  const uncompressedSha256 = computeSha256(jsonBuffer.toString('utf8'));
  const gzipped = zlib.gzipSync(jsonBuffer, { level: 9 });
  const encrypted = Boolean(encKey);
  const finalBytes = encrypted ? encryptBufferAes256Gcm(gzipped, encKey) : gzipped;
  const fileSha256 = crypto.createHash('sha256').update(finalBytes).digest('hex');

  fs.mkdirSync(outDir, { recursive: true, mode: 0o700 });
  const filename = `scraproot_offsite_${safeStamp}.json.gz${encrypted ? '.enc' : ''}`;
  const outPath = path.join(outDir, filename);
  const manifestPath = `${outPath}.sha256.json`;

  const manifest: OffsiteBackupManifest = {
    filename,
    exportedAt: payloadObj.exportedAt,
    source: payloadObj.source,
    encrypted,
    cipher: encrypted ? 'aes-256-gcm' : 'none',
    uncompressedSha256,
    fileSha256,
    fileSizeBytes: finalBytes.length,
    excludedSecurityTables: EXCLUDED_SECURITY_TABLES,
    counts: payloadObj.counts,
  };

  fs.writeFileSync(outPath, finalBytes, { mode: 0o600 });
  fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2), { mode: 0o600 });
  try {
    fs.chmodSync(outPath, 0o600);
    fs.chmodSync(manifestPath, 0o600);
  } catch {
    // non-POSIX filesystem fallback
  }

  return { outPath, manifestPath, manifest };
}

/**
 * Isolated staging verification of an off-site backup archive.
 * Reads strictly from disk, verifies checksums, decrypts/decompresses in memory,
 * checks uniqueness and canonical SHA-256 hashes of every certificate record.
 * NEVER touches production Supabase.
 */
export function verifyOffsiteBackupFile(
  filePath: string,
  encKey: string
): OffsiteVerifyResult {
  const resolved = path.resolve(filePath);
  const manifestPath = `${resolved}.sha256.json`;
  const errors: string[] = [];

  if (!fs.existsSync(resolved)) {
    throw new Error(`Backup file not found: ${resolved}`);
  }
  if (!fs.existsSync(manifestPath)) {
    throw new Error(`Backup manifest not found: ${manifestPath}`);
  }

  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8')) as OffsiteBackupManifest;
  const rawBytes = fs.readFileSync(resolved);
  const actualFileSha = crypto.createHash('sha256').update(rawBytes).digest('hex');
  const fileSha256Match = actualFileSha === manifest.fileSha256;
  if (!fileSha256Match) {
    errors.push('Encrypted/compressed file SHA-256 mismatch against manifest.');
  }

  let gzipped: Buffer;
  if (manifest.encrypted) {
    if (!encKey) {
      throw new Error('Backup is encrypted; BACKUP_ENCRYPTION_KEY is required to verify.');
    }
    gzipped = decryptBufferAes256Gcm(rawBytes, encKey);
  } else {
    gzipped = rawBytes;
  }

  const jsonBuffer = zlib.gunzipSync(gzipped);
  const jsonText = jsonBuffer.toString('utf8');
  const actualUncompressedSha = computeSha256(jsonText);
  const uncompressedSha256Match = actualUncompressedSha === manifest.uncompressedSha256;
  if (!uncompressedSha256Match) {
    errors.push('Uncompressed JSON payload SHA-256 mismatch against manifest.');
  }

  const payload = JSON.parse(jsonText) as OffsiteBackupPayload;
  const actualCounts: OffsiteBackupPayload['counts'] = {
    certificates: Array.isArray(payload.certificates) ? payload.certificates.length : -1,
    reservedCertNumbers: Array.isArray(payload.reservedCertNumbers)
      ? payload.reservedCertNumbers.length
      : -1,
    reservedRegNumbers: Array.isArray(payload.reservedRegNumbers)
      ? payload.reservedRegNumbers.length
      : -1,
    vehicleRegistrationRegistry: Array.isArray(payload.vehicleRegistrationRegistry)
      ? payload.vehicleRegistrationRegistry.length
      : -1,
    certificateVersions: Array.isArray(payload.certificateVersions)
      ? payload.certificateVersions.length
      : -1,
    auditLogs: Array.isArray(payload.auditLogs) ? payload.auditLogs.length : -1,
    idempotencyKeys: Array.isArray(payload.idempotencyKeys) ? payload.idempotencyKeys.length : 0,
    driveSyncLogs: Array.isArray(payload.driveSyncLogs) ? payload.driveSyncLogs.length : 0,
    systemErrors: Array.isArray(payload.systemErrors) ? payload.systemErrors.length : 0,
  };

  const countsMatch =
    actualCounts.certificates === manifest.counts.certificates &&
    actualCounts.reservedCertNumbers === manifest.counts.reservedCertNumbers &&
    actualCounts.reservedRegNumbers === manifest.counts.reservedRegNumbers &&
    actualCounts.vehicleRegistrationRegistry === manifest.counts.vehicleRegistrationRegistry &&
    actualCounts.certificateVersions === manifest.counts.certificateVersions &&
    actualCounts.auditLogs === manifest.counts.auditLogs &&
    (manifest.counts.idempotencyKeys === undefined ||
      actualCounts.idempotencyKeys === manifest.counts.idempotencyKeys) &&
    (manifest.counts.driveSyncLogs === undefined ||
      actualCounts.driveSyncLogs === manifest.counts.driveSyncLogs) &&
    (manifest.counts.systemErrors === undefined ||
      actualCounts.systemErrors === manifest.counts.systemErrors);
  if (!countsMatch) {
    errors.push('Record counts inside restored payload do not match manifest counts.');
  }

  const seenIds = new Set<string>();
  const seenCertNos = new Set<string>();
  const seenRegNos = new Set<string>();
  const seenQrTokens = new Set<string>();
  let canonicalHashMismatches = 0;

  for (const cert of payload.certificates ?? []) {
    if (cert.id) seenIds.add(cert.id);
    if (cert.certificateNumber) seenCertNos.add(cert.certificateNumber.toUpperCase());
    if (cert.scrappingRegNumber) seenRegNos.add(cert.scrappingRegNumber.toUpperCase());
    if (cert.qrToken) seenQrTokens.add(cert.qrToken);
    if (!verifyCertificateCanonicalHash(cert).valid) {
      canonicalHashMismatches++;
    }
  }

  const totalCerts = (payload.certificates ?? []).length;
  const uniqueIdsOk = seenIds.size === totalCerts;
  const uniqueCertNumbersOk = seenCertNos.size === totalCerts;
  const uniqueRegNumbersOk = seenRegNos.size === totalCerts;
  const uniqueQrTokensOk = seenQrTokens.size === totalCerts;
  if (!uniqueIdsOk) errors.push('Duplicate certificate UUID detected in backup.');
  if (!uniqueCertNumbersOk) errors.push('Duplicate certificate number detected in backup.');
  if (!uniqueRegNumbersOk) errors.push('Duplicate scrapping registration number detected in backup.');
  if (!uniqueQrTokensOk) errors.push('Duplicate QR token detected in backup.');
  if (canonicalHashMismatches > 0) {
    errors.push(`Canonical SHA-256 hash mismatch on ${canonicalHashMismatches} certificate(s).`);
  }

  // Defensive check: ensure zero password hashes slipped into backup JSON
  const leakedFields = [
    'maker_password_hash',
    'main_admin_password_hash',
    'protected_password_hash',
    'delete_password_hash',
  ];
  for (const field of leakedFields) {
    if (jsonText.includes(`"${field}"`)) {
      errors.push(`Security check failed: unexpected secret field "${field}" present in backup.`);
    }
  }

  return {
    valid: errors.length === 0,
    filePath: resolved,
    manifestPath,
    encrypted: manifest.encrypted,
    fileSha256Match,
    uncompressedSha256Match,
    countsMatch,
    uniqueIdsOk,
    uniqueCertNumbersOk,
    uniqueRegNumbersOk,
    uniqueQrTokensOk,
    canonicalHashMismatches,
    counts: actualCounts,
    errors,
  };
}

async function runCli(): Promise<void> {
  const args = process.argv.slice(2);
  const encKey = process.env.BACKUP_ENCRYPTION_KEY?.trim() || '';
  const verifyIdx = args.indexOf('--verify');

  if (verifyIdx !== -1) {
    const targetFile = args[verifyIdx + 1];
    if (!targetFile) {
      console.error('[FAILED] Usage: npx tsx scripts/offsite-backup.ts --verify <backup-file>');
      process.exit(1);
    }
    const result = verifyOffsiteBackupFile(targetFile, encKey);
    console.log(JSON.stringify({ status: result.valid ? 'ok' : 'failed', ...result }, null, 2));
    if (!result.valid) process.exit(1);
    return;
  }

  const requireEncryption = args.includes('--require-encryption');
  if (requireEncryption && !/^[0-9a-fA-F]{64}$/.test(encKey)) {
    console.error(
      '[FAILED] --require-encryption set, but BACKUP_ENCRYPTION_KEY (64 hex chars) is missing or invalid.'
    );
    process.exit(1);
  }
  if (!encKey) {
    console.warn(
      '[WARNING] BACKUP_ENCRYPTION_KEY is not set — writing unencrypted gzip archive. Set a 64-hex key for production off-site backups.'
    );
  }

  const url = normalizeSupabaseEnvValue(process.env.SUPABASE_URL);
  const key = normalizeSupabaseEnvValue(process.env.SUPABASE_SERVICE_ROLE_KEY);
  const schema = normalizeSupabaseEnvValue(process.env.SUPABASE_DB_SCHEMA) || 'public';
  const outDir = path.resolve(process.env.BACKUP_OUTPUT_DIR?.trim() || './backups-offsite');

  if (!url || !key) {
    console.error('[FAILED] Missing SUPABASE_URL or SUPABASE_SERVICE_ROLE_KEY in environment.');
    process.exit(1);
  }

  const store = new SupabaseStore({ url, serviceRoleKey: key, schema });
  const ping = await store.ping();
  if (!ping.ok) {
    console.error(`[FAILED] Unable to reach Supabase PostgreSQL: ${ping.message}`);
    process.exit(1);
  }

  const [
    certs,
    reserved,
    vehicleRegRecords,
    versions,
    auditLogs,
    idempotencyKeys,
    driveSyncLogs,
    systemErrors,
    settings,
  ] = await Promise.all([
    store.getAllCertificates(),
    store.getAllReservedNumbers(),
    store.getAllVehicleRegistrationRecords(),
    store.getAllCertificateVersions(),
    store.getAllAuditLogs(),
    store.getAllIdempotencyRecords(),
    store.getAllDriveSyncLogs(),
    store.getAllSystemErrors(),
    store.getSettings(),
  ]);

  const exportedAt = new Date().toISOString();
  const payloadObj: OffsiteBackupPayload = {
    schemaVersion: 5,
    exportedAt,
    source: `${store.databaseHost ?? 'unknown'}/${store.databaseSchema}`,
    note: 'Read-only off-site backup. Includes all non-secret registry and operational tables. Excludes password hashes, auth sessions, rate-limit rows, and PDF binaries (PDFs are generated on demand unless Google Drive archival is enabled).',
    excludedSecurityTables: EXCLUDED_SECURITY_TABLES,
    counts: {
      certificates: certs.length,
      reservedCertNumbers: reserved.certNumbers.length,
      reservedRegNumbers: reserved.regNumbers.length,
      vehicleRegistrationRegistry: vehicleRegRecords.length,
      certificateVersions: versions.length,
      auditLogs: auditLogs.length,
      idempotencyKeys: idempotencyKeys.length,
      driveSyncLogs: driveSyncLogs.length,
      systemErrors: systemErrors.length,
    },
    certificates: certs,
    reservedCertNumbers: reserved.certNumbers,
    reservedRegNumbers: reserved.regNumbers,
    vehicleRegistrationRegistry: vehicleRegRecords,
    certificateVersions: versions,
    auditLogs,
    idempotencyKeys,
    driveSyncLogs,
    systemErrors,
    pdfReferences: certs.map((c) => ({
      certificateId: c.id,
      certificateNumber: c.certificateNumber,
      brand: resolveCertificateBrand(c),
      version: c.version,
      pdfStoragePath: c.pdfStoragePath ?? null,
      pdfVersions: c.pdfVersions ?? [],
      driveFileId: c.driveFileId ?? null,
      driveSyncStatus: c.driveSyncStatus,
    })),
    settings,
  };

  const { outPath, manifestPath, manifest } = writeOffsiteBackupArtifact(
    payloadObj,
    outDir,
    encKey
  );

  // Immediately run isolated read-back verification on the written archive
  const verified = verifyOffsiteBackupFile(outPath, encKey);
  console.log(
    JSON.stringify({
      status: verified.valid ? 'ok' : 'failed',
      outPath,
      manifestPath,
      encrypted: manifest.encrypted,
      fileSha256: manifest.fileSha256,
      uncompressedSha256: manifest.uncompressedSha256,
      counts: manifest.counts,
      excludedSecurityTables: manifest.excludedSecurityTables,
      fileSizeBytes: manifest.fileSizeBytes,
      readBackVerified: verified.valid,
      canonicalHashMismatches: verified.canonicalHashMismatches,
    })
  );
  if (!verified.valid) {
    console.error('[FAILED] Read-back verification errors:', verified.errors);
    process.exit(1);
  }
}

// Only execute CLI when invoked directly (allows isolated unit testing safely)
const invokedPath = process.argv[1] ? path.resolve(process.argv[1]) : '';
if (invokedPath.endsWith('offsite-backup.ts')) {
  runCli().catch((err) => {
    console.error('[FAILED]', err instanceof Error ? err.message : 'Off-site backup error');
    process.exit(1);
  });
}
