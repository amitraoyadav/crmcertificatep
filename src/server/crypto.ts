import crypto from 'node:crypto';
import type { CertificateBrand, CertificateRecord, SessionInfo, UserRole } from '../shared/types.ts';
import { maskVehicleIdNumber } from '../shared/vehicleData.ts';

const SCRYPT_KEYLEN = 64;
const SCRYPT_PARAMS = { N: 16384, r: 8, p: 1 };

// Ephemeral fallback ONLY for local staging without ADMIN_SESSION_SECRET or SUPABASE_SERVICE_ROLE_KEY
const ephemeralFallbackSecret = crypto.randomBytes(32).toString('hex');

function stripWrappingQuotes(value: string | undefined): string {
  if (!value) return '';
  let trimmed = value.trim();
  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"') && trimmed.length >= 2) ||
    (trimmed.startsWith("'") && trimmed.endsWith("'") && trimmed.length >= 2)
  ) {
    trimmed = trimmed.slice(1, -1).trim();
  }
  return trimmed;
}

/**
 * Derives a consistent 256-bit HMAC session signing key across ALL server instances:
 * 1. Primary: `ADMIN_SESSION_SECRET` (>= 16 chars).
 * 2. Production fallback: deterministic HMAC derived from private server-side
 *    Supabase credentials (`SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`), which are
 *    identical across every server instance and never exposed to clients.
 * 3. Local dev/staging fallback: process-local random secret.
 */
const HEX64_REGEX = /^[0-9a-fA-F]{64}$/;

export function isStrictSessionSecretRequired(): boolean {
  return String(process.env.REQUIRE_STRICT_SESSION_SECRET || '').trim().toLowerCase() === 'true';
}

function getSessionSecret(): Buffer {
  const configured = stripWrappingQuotes(process.env.ADMIN_SESSION_SECRET);
  if (isStrictSessionSecretRequired()) {
    if (!HEX64_REGEX.test(configured)) {
      const err = new Error(
        'Server session secret (ADMIN_SESSION_SECRET) must be configured as a dedicated 64-character hexadecimal string.'
      ) as Error & { code?: string };
      err.code = 'SESSION_SECRET_INVALID_OR_MISSING';
      throw err;
    }
    return crypto.createHash('sha256').update(configured).digest();
  }

  if (configured.length >= 16) {
    return crypto.createHash('sha256').update(configured).digest();
  }

  const sbUrl = stripWrappingQuotes(process.env.SUPABASE_URL);
  const sbKey = stripWrappingQuotes(process.env.SUPABASE_SERVICE_ROLE_KEY);
  if (sbUrl && sbKey.length >= 24) {
    return crypto
      .createHmac('sha256', 'parivahan-scrappers-session-signing-v2')
      .update(`${sbUrl}|${sbKey}`)
      .digest();
  }

  // Session revocation on password rotation, logout, or recovery is enforced globally across
  // all instances via Supabase admins (primary_credentials.session_version) & auth_sessions.
  return crypto.createHash('sha256').update(ephemeralFallbackSecret).digest();
}

export function getSessionSecretStatus(): {
  status: 'configured' | 'missing';
  activeFallback: 'none' | 'supabase_service_role_hmac' | 'ephemeral_dev_only';
  strongHex64: boolean;
} {
  const configured = stripWrappingQuotes(process.env.ADMIN_SESSION_SECRET);
  if (configured.length >= 16) {
    return {
      status: 'configured',
      activeFallback: 'none',
      strongHex64: HEX64_REGEX.test(configured),
    };
  }
  const sbUrl = stripWrappingQuotes(process.env.SUPABASE_URL);
  const sbKey = stripWrappingQuotes(process.env.SUPABASE_SERVICE_ROLE_KEY);
  if (sbUrl && sbKey.length >= 24) {
    return {
      status: 'missing',
      activeFallback: 'supabase_service_role_hmac',
      strongHex64: false,
    };
  }
  return { status: 'missing', activeFallback: 'ephemeral_dev_only', strongHex64: false };
}

export function generateSessionId(): string {
  return `sess_${crypto.randomBytes(24).toString('hex')}`;
}

export function generateCertificateUuid(): string {
  return crypto.randomUUID();
}

export type PasswordHashValidationResult =
  | { valid: true; salt: string; keyHex: string }
  | { valid: false; reason: string };

export function validateScryptHashFormat(storedHash: unknown): PasswordHashValidationResult {
  if (typeof storedHash !== 'string' || storedHash.length === 0) {
    return { valid: false, reason: 'hash_missing_or_empty' };
  }
  if (storedHash !== storedHash.trim()) {
    return { valid: false, reason: 'hash_has_leading_or_trailing_whitespace' };
  }
  const parts = storedHash.split('$');
  if (parts.length !== 3) {
    return { valid: false, reason: `invalid_segment_count_${parts.length}` };
  }
  const [algorithm, salt, keyHex] = parts;
  if (algorithm !== 'scrypt') {
    return { valid: false, reason: 'unsupported_algorithm_prefix' };
  }
  if (!salt || salt.length < 16 || /\s/.test(salt)) {
    return { valid: false, reason: 'invalid_salt_format' };
  }
  if (!keyHex || keyHex.length !== SCRYPT_KEYLEN * 2 || !/^[0-9a-fA-F]+$/.test(keyHex)) {
    return { valid: false, reason: 'invalid_derived_key_hex_format' };
  }
  return { valid: true, salt, keyHex };
}

export function normalizeAuthUsernameInput(raw: unknown): string {
  if (typeof raw !== 'string') return '';
  return raw
    .replace(/^\uFEFF/, '')
    .replace(/[\u200B-\u200D\u2060]/g, '')
    .normalize('NFC')
    .trim()
    .replace(/\s+/g, ' ')
    .slice(0, 60);
}

/**
 * Normalizes password inputs without ever altering intentional characters or spaces:
 * strips only invisible copy-paste artifacts (BOM, zero-width chars, CR/LF) and applies Unicode NFC.
 */
export function normalizeAuthPasswordInput(raw: unknown): string {
  if (typeof raw !== 'string') return '';
  return raw
    .replace(/^\uFEFF/, '')
    .replace(/[\u200B-\u200D\u2060\r\n]/g, '')
    .normalize('NFC');
}

/**
 * Safely normalizes accidental copy-paste whitespace, BOM, or shell-escaped `scrypt\$`
 * on a stored scrypt hash ONLY when the cleaned string is a strictly valid scrypt hash.
 * Genuinely corrupted or non-scrypt hashes are returned unchanged so format validation flags them.
 */
export function normalizeStoredScryptHash(raw: unknown): string {
  if (typeof raw !== 'string') return '';
  const cleaned = raw
    .replace(/^\uFEFF/, '')
    .replace(/[\u200B-\u200D\u2060]/g, '')
    .trim()
    .replace(/^scrypt\\\$/i, 'scrypt$')
    .replace(/\\\$/g, '$');
  if (cleaned !== raw && validateScryptHashFormat(cleaned).valid) {
    return cleaned;
  }
  return raw;
}

export function hashPassword(plainPassword: string): string {
  const normalized = normalizeAuthPasswordInput(plainPassword);
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(normalized, salt, SCRYPT_KEYLEN, SCRYPT_PARAMS);
  return `scrypt$${salt}$${derived.toString('hex')}`;
}

export function verifyPassword(plainPassword: string, storedHash: string): boolean {
  if (!plainPassword || !storedHash) return false;
  const parsed = validateScryptHashFormat(storedHash);
  if (!parsed.valid) return false;

  try {
    const normalized = normalizeAuthPasswordInput(plainPassword);
    const derived = crypto.scryptSync(normalized, parsed.salt, SCRYPT_KEYLEN, SCRYPT_PARAMS);
    const expected = Buffer.from(parsed.keyHex, 'hex');
    if (derived.length !== expected.length) return false;
    return crypto.timingSafeEqual(derived, expected);
  } catch {
    return false;
  }
}

export function timingSafeStringEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  const maxLen = Math.max(bufA.length, bufB.length, 1);
  const paddedA = Buffer.alloc(maxLen);
  const paddedB = Buffer.alloc(maxLen);
  bufA.copy(paddedA);
  bufB.copy(paddedB);
  return crypto.timingSafeEqual(paddedA, paddedB) && bufA.length === bufB.length;
}

export function signSessionToken(payload: {
  sid?: string;
  username: string;
  role: UserRole;
  sessionVersion: number;
  ttlSeconds?: number;
  rememberMe?: boolean;
}): { token: string; session: SessionInfo } {
  const nowSec = Math.floor(Date.now() / 1000);
  const defaultTtl = payload.role === 'main_admin' ? 2 * 60 * 60 : 4 * 60 * 60;
  const session: SessionInfo = {
    sid: payload.sid ?? generateSessionId(),
    username: payload.username,
    role: payload.role,
    sessionVersion: payload.sessionVersion,
    issuedAt: nowSec * 1000,
    expiresAt: (nowSec + (payload.ttlSeconds ?? defaultTtl)) * 1000,
    ...(payload.rememberMe ? { rememberMe: true } : {}),
  };

  const bodyB64 = Buffer.from(JSON.stringify(session), 'utf8').toString('base64url');
  const sig = crypto
    .createHmac('sha256', getSessionSecret())
    .update(bodyB64)
    .digest('base64url');

  return { token: `${bodyB64}.${sig}`, session };
}

export interface ScrapRouteAuthPayload {
  scope: 'scrap_route_issuance';
  sid: string;
  username: string;
  sessionVersion: number;
  issuedAt: number;
  expiresAt: number;
}

export function signScrapRouteAuthToken(payload: {
  sid: string;
  username: string;
  sessionVersion: number;
  ttlSeconds?: number;
  expiresAt?: number;
}): { token: string; expiresAt: number } {
  const nowMs = Date.now();
  const nowSec = Math.floor(nowMs / 1000);
  const ttl = payload.ttlSeconds ?? 2 * 60 * 60; // 2 hours fallback default
  const resolvedExpiresAt =
    typeof payload.expiresAt === 'number' && Number.isFinite(payload.expiresAt) && payload.expiresAt > nowMs
      ? payload.expiresAt
      : (nowSec + ttl) * 1000;
  const data: ScrapRouteAuthPayload = {
    scope: 'scrap_route_issuance',
    sid: payload.sid,
    username: payload.username,
    sessionVersion: payload.sessionVersion,
    issuedAt: nowSec * 1000,
    expiresAt: resolvedExpiresAt,
  };
  const bodyB64 = Buffer.from(JSON.stringify(data), 'utf8').toString('base64url');
  const sig = crypto
    .createHmac('sha256', getSessionSecret())
    .update(`sr:${bodyB64}`)
    .digest('base64url');
  return { token: `${bodyB64}.${sig}`, expiresAt: data.expiresAt };
}

export function verifyScrapRouteAuthToken(
  token: string,
  expected: { sid?: string; username: string; sessionVersion: number }
): { ok: true; expiresAt: number } | { ok: false } {
  if (!token || typeof token !== 'string') return { ok: false };
  const dotIdx = token.indexOf('.');
  if (dotIdx <= 0 || dotIdx === token.length - 1) return { ok: false };
  const bodyB64 = token.slice(0, dotIdx);
  const sig = token.slice(dotIdx + 1);
  const expectedSig = crypto
    .createHmac('sha256', getSessionSecret())
    .update(`sr:${bodyB64}`)
    .digest('base64url');
  if (!timingSafeStringEqual(sig, expectedSig)) return { ok: false };

  try {
    const parsed = JSON.parse(
      Buffer.from(bodyB64, 'base64url').toString('utf8')
    ) as ScrapRouteAuthPayload;
    if (parsed.scope !== 'scrap_route_issuance') return { ok: false };
    if (typeof parsed.expiresAt !== 'number' || Date.now() >= parsed.expiresAt) return { ok: false };
    if (parsed.sessionVersion !== expected.sessionVersion) return { ok: false };
    if (parsed.username !== expected.username) return { ok: false };
    if (expected.sid && parsed.sid !== expected.sid) return { ok: false };
    return { ok: true, expiresAt: parsed.expiresAt };
  } catch {
    return { ok: false };
  }
}

export type SessionTokenVerificationResult =
  | { ok: true; session: SessionInfo }
  | {
      ok: false;
      reason: 'TOKEN_MALFORMED' | 'SIGNATURE_INVALID' | 'EXPIRED' | 'VERSION_MISMATCH';
    };

export function verifySessionTokenDetailed(
  token: string,
  expectedSessionVersion: number
): SessionTokenVerificationResult {
  if (!token || typeof token !== 'string') {
    return { ok: false, reason: 'TOKEN_MALFORMED' };
  }
  const dotIdx = token.indexOf('.');
  if (dotIdx <= 0 || dotIdx === token.length - 1) {
    return { ok: false, reason: 'TOKEN_MALFORMED' };
  }

  const bodyB64 = token.slice(0, dotIdx);
  const sig = token.slice(dotIdx + 1);
  const expectedSig = crypto
    .createHmac('sha256', getSessionSecret())
    .update(bodyB64)
    .digest('base64url');

  if (!timingSafeStringEqual(sig, expectedSig)) {
    return { ok: false, reason: 'SIGNATURE_INVALID' };
  }

  try {
    const parsed = JSON.parse(Buffer.from(bodyB64, 'base64url').toString('utf8')) as SessionInfo;
    if (!parsed || typeof parsed.expiresAt !== 'number') {
      return { ok: false, reason: 'TOKEN_MALFORMED' };
    }
    if (Date.now() >= parsed.expiresAt) {
      return { ok: false, reason: 'EXPIRED' };
    }
    if (parsed.sessionVersion !== expectedSessionVersion) {
      return { ok: false, reason: 'VERSION_MISMATCH' };
    }
    if (parsed.role !== 'maker' && parsed.role !== 'main_admin') {
      return { ok: false, reason: 'TOKEN_MALFORMED' };
    }
    if (!parsed.username || typeof parsed.username !== 'string') {
      return { ok: false, reason: 'TOKEN_MALFORMED' };
    }
    return { ok: true, session: parsed };
  } catch {
    return { ok: false, reason: 'TOKEN_MALFORMED' };
  }
}

export function verifySessionToken(
  token: string,
  expectedSessionVersion: number
): SessionInfo | null {
  const res = verifySessionTokenDetailed(token, expectedSessionVersion);
  return res.ok ? res.session : null;
}

export function resolveCertificateBrand(cert: {
  brand?: CertificateBrand;
  certificateNumber?: string;
}): CertificateBrand {
  if (cert.brand === 'scrap_route') return 'scrap_route';
  if (cert.brand === 'parivahan') return 'parivahan';
  if (cert.certificateNumber && cert.certificateNumber.trim().toUpperCase().startsWith('SR/')) {
    return 'scrap_route';
  }
  return 'parivahan';
}

export function generateRandomCertificateNumber(
  issueDate?: string,
  brand: CertificateBrand = 'parivahan'
): {
  certificateNumber: string;
  issueYearShort: string;
} {
  let yearNum = new Date().getFullYear();
  if (issueDate && /^\d{4}-\d{2}-\d{2}/.test(issueDate)) {
    const parsedYear = Number(issueDate.slice(0, 4));
    if (parsedYear >= 2020 && parsedYear <= 2099) {
      yearNum = parsedYear;
    }
  }
  const yy = String(yearNum).slice(-2);
  const sevenDigits = crypto.randomInt(1000000, 10000000);
  const prefix = brand === 'scrap_route' ? 'SR' : 'PS';
  return {
    certificateNumber: `${prefix}/${yy}/R${sevenDigits}`,
    issueYearShort: yy,
  };
}

export function generateRandomScrappingRegNumber(brand: CertificateBrand = 'parivahan'): string {
  const sixDigits = crypto.randomInt(100000, 1000000);
  return brand === 'scrap_route' ? `SR-REG-${sixDigits}` : `REG-C${sixDigits}`;
}

export function isValidCertificateNumberFormat(
  value: string,
  brand?: CertificateBrand
): boolean {
  if (brand === 'parivahan') return /^PS\/\d{2}\/R\d{7}$/.test(value);
  if (brand === 'scrap_route') return /^SR\/\d{2}\/R\d{7}$/.test(value);
  return /^(PS|SR)\/\d{2}\/R\d{7}$/.test(value);
}

export function isValidScrappingRegFormat(
  value: string,
  brand?: CertificateBrand
): boolean {
  if (brand === 'parivahan') return /^REG-C\d{6}$/.test(value);
  if (brand === 'scrap_route') return /^SR-REG-\d{6}$/.test(value);
  return /^(REG-C|SR-REG-)\d{6}$/.test(value);
}

export function generateQrToken(): string {
  return crypto.randomBytes(24).toString('hex');
}

export function generateRecordId(prefix: string): string {
  return `${prefix}_${Date.now().toString(36)}_${crypto.randomBytes(6).toString('hex')}`;
}

export function computeCanonicalHash(
  cert: Pick<
    CertificateRecord,
    | 'brand'
    | 'certificateNumber'
    | 'scrappingRegNumber'
    | 'status'
    | 'version'
    | 'issueDate'
    | 'handoverDate'
    | 'ownerName'
    | 'vehicleRegNumber'
    | 'make'
    | 'model'
    | 'manufactureYear'
    | 'chassisNumber'
    | 'engineNumber'
    | 'rtoAuthority'
    | 'facilityRvsfCode'
    | 'qrToken'
  >
): string {
  // Preserve 100% backward compatibility with all existing Parivahan certificate hashes
  // while cryptographically binding brand identity on Scrap Root certificates.
  const isScrapRoute = resolveCertificateBrand(cert) === 'scrap_route';
  const canonicalPayload = {
    ...(isScrapRoute ? { brand: 'SCRAP_ROUTE' } : {}),
    certificateNumber: cert.certificateNumber.trim().toUpperCase(),
    scrappingRegNumber: cert.scrappingRegNumber.trim().toUpperCase(),
    status: cert.status,
    version: cert.version,
    issueDate: cert.issueDate.trim(),
    handoverDate: cert.handoverDate.trim(),
    ownerName: cert.ownerName.trim().toUpperCase(),
    vehicleRegNumber: cert.vehicleRegNumber.trim().toUpperCase(),
    make: cert.make.trim().toUpperCase(),
    model: cert.model.trim().toUpperCase(),
    manufactureYear: Number(cert.manufactureYear),
    chassisNumber: cert.chassisNumber.trim().toUpperCase(),
    engineNumber: cert.engineNumber.trim().toUpperCase(),
    rtoAuthority: (cert.rtoAuthority ?? '').trim().toUpperCase(),
    facilityRvsfCode: cert.facilityRvsfCode.trim().toUpperCase(),
    qrToken: cert.qrToken,
  };

  return crypto
    .createHash('sha256')
    .update(JSON.stringify(canonicalPayload))
    .digest('hex');
}

export function computeCanonicalHashV2(
  cert: Pick<
    CertificateRecord,
    | 'brand'
    | 'certificateNumber'
    | 'scrappingRegNumber'
    | 'status'
    | 'version'
    | 'issueDate'
    | 'handoverDate'
    | 'ownerName'
    | 'ownerAddress'
    | 'idProofType'
    | 'idProofNumber'
    | 'vehicleRegNumber'
    | 'make'
    | 'model'
    | 'manufactureYear'
    | 'chassisNumber'
    | 'engineNumber'
    | 'unhideChassisEngine'
    | 'rtoAuthority'
    | 'facilityName'
    | 'facilityRvsfCode'
    | 'facilityAddress'
    | 'remarks'
    | 'qrToken'
  >
): string {
  const brand = resolveCertificateBrand(cert);
  const canonicalPayload = {
    hashVersion: 2,
    brand: brand === 'scrap_route' ? 'SCRAP_ROUTE' : 'PARIVAHAN',
    certificateNumber: cert.certificateNumber.trim().toUpperCase(),
    scrappingRegNumber: cert.scrappingRegNumber.trim().toUpperCase(),
    status: cert.status,
    version: cert.version,
    issueDate: cert.issueDate.trim(),
    handoverDate: cert.handoverDate.trim(),
    ownerName: cert.ownerName.trim().toUpperCase(),
    ownerAddress: (cert.ownerAddress ?? '').trim().toUpperCase(),
    idProofType: (cert.idProofType ?? '').trim().toUpperCase(),
    idProofNumber: (cert.idProofNumber ?? '').trim().toUpperCase(),
    vehicleRegNumber: cert.vehicleRegNumber.trim().toUpperCase(),
    make: cert.make.trim().toUpperCase(),
    model: cert.model.trim().toUpperCase(),
    manufactureYear: Number(cert.manufactureYear),
    chassisNumber: cert.chassisNumber.trim().toUpperCase(),
    engineNumber: cert.engineNumber.trim().toUpperCase(),
    unhideChassisEngine: Boolean(cert.unhideChassisEngine),
    rtoAuthority: (cert.rtoAuthority ?? '').trim().toUpperCase(),
    facilityName: (cert.facilityName ?? '').trim().toUpperCase(),
    facilityRvsfCode: (cert.facilityRvsfCode ?? '').trim().toUpperCase(),
    facilityAddress: (cert.facilityAddress ?? '').trim().toUpperCase(),
    remarks: (cert.remarks ?? '').trim(),
    qrToken: cert.qrToken,
  };

  return crypto
    .createHash('sha256')
    .update(JSON.stringify(canonicalPayload))
    .digest('hex');
}

export function verifyCertificateCanonicalHash(cert: CertificateRecord): {
  valid: boolean;
  recomputedHash: string;
  hashVersion: 1 | 2;
} {
  const hashVersion: 1 | 2 = cert.hashVersion === 2 ? 2 : 1;
  const recomputedHash =
    hashVersion === 2 ? computeCanonicalHashV2(cert) : computeCanonicalHash(cert);
  const valid =
    typeof cert.canonicalHash === 'string' &&
    cert.canonicalHash.length > 0 &&
    timingSafeStringEqual(recomputedHash, cert.canonicalHash);
  return { valid, recomputedHash, hashVersion };
}

export function computeSha256(data: string): string {
  return crypto.createHash('sha256').update(data, 'utf8').digest('hex');
}

export function maskSensitiveNumber(value: string): string {
  return maskVehicleIdNumber(value);
}

/**
 * Normalizes vehicle registration numbers consistently for duplicate detection
 * (uppercase, stripping spaces/hyphens/punctuation) while allowing the original
 * entered display format to remain untouched on the certificate record.
 */
export function normalizeVehicleRegNumber(raw: string): string {
  return String(raw ?? '')
    .trim()
    .toUpperCase()
    .replace(/[^A-Z0-9]/g, '');
}

/**
 * Builds an immutable PDF storage reference anchored to the immutable
 * certificate UUID and version number (never customer name or registration alone).
 */
export function buildImmutablePdfStoragePath(
  certificateId: string,
  version: number,
  certificateNumber: string
): string {
  const safeId = certificateId.trim().replace(/[^A-Za-z0-9_-]/g, '_');
  const safeCertNo = certificateNumber
    .trim()
    .toUpperCase()
    .replace(/[\\/]+/g, '-')
    .replace(/[^A-Za-z0-9._-]/g, '-');
  const safeVer = Math.max(1, Math.floor(Number(version) || 1));
  return `certificates/${safeId}/v${safeVer}/${safeCertNo}.pdf`;
}
