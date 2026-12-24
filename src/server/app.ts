import express, { type NextFunction, type Request, type Response } from 'express';
import cookieParser from 'cookie-parser';
import type {
  AdminConfigHealth,
  AuthStatusResponse,
  CertificateBrand,
  CertificatePdfVersionRef,
  CertificateRecord,
  CertificateVersionDocument,
  CreateCertificateInput,
  DashboardStats,
  DuplicateRegistrationMatch,
  IdProofType,
  OriginalCertificateSnapshot,
  PublicVerificationResult,
  SessionInfo,
  SystemSettings,
  UserRole,
} from '../shared/types.ts';
import {
  buildImmutablePdfStoragePath,
  computeCanonicalHashV2,
  computeSha256,
  generateCertificateUuid,
  generateQrToken,
  verifyCertificateCanonicalHash,
  generateRecordId,
  getSessionSecretStatus,
  isStrictSessionSecretRequired,
  hashPassword,
  isValidCertificateNumberFormat,
  isValidScrappingRegFormat,
  maskSensitiveNumber,
  normalizeAuthPasswordInput,
  normalizeAuthUsernameInput,
  normalizeVehicleRegNumber,
  resolveCertificateBrand,
  signScrapRouteAuthToken,
  signSessionToken,
  timingSafeStringEqual,
  validateScryptHashFormat,
  verifyPassword,
  verifyScrapRouteAuthToken,
  verifySessionTokenDetailed,
} from './crypto.ts';
import { isDriveConfigured, syncCertificateToDriveInBackground } from './driveSync.ts';
import {
  computeCertificateFieldDiffs,
  computeChangedCertificateFields,
  extractCertificateCoreFields,
  runReadOnlyIntegrityAudit,
  verifyBackupInStaging,
} from './integrity.ts';
import {
  checkRateLimitShared,
  clearAllAuthFailuresShared,
  clearAuthFailuresShared,
  recordAuthFailureShared,
} from './rateLimit.ts';
import {
  getStore,
  type AuthRateLimitScope,
  type RegistryStore,
  type StoredCredentials,
  type StoredSession,
} from './store.ts';
import { createNumberReservationLedger } from './numberGenerator.ts';

const SESSION_COOKIE_NAME = 'ps_session';
const SCRAP_ROUTE_COOKIE_NAME = 'ps_sr_auth';
const SCRAP_ROUTE_AUTH_TTL_SECONDS = 2 * 60 * 60; // 2 hours
const REMEMBER_ME_TTL_SECONDS = 30 * 24 * 60 * 60; // 30 days
export const AUTH_ENGINE_VERSION = '2026-12-supabase-scrypt-v3';

const VALID_ID_PROOFS = new Set<IdProofType>([
  '',
  'Aadhaar Card',
  'PAN Card',
  'Driving License',
  'Passport',
  'Voter ID',
]);

interface AuthedRequest extends Request {
  session?: SessionInfo;
}

function getClientIp(req: Request): string {
  const candidates: Array<string | string[] | undefined> = [
    req.headers['x-vercel-forwarded-for'],
    req.headers['x-forwarded-for'],
    req.headers['x-real-ip'],
  ];
  for (const raw of candidates) {
    const first = Array.isArray(raw) ? raw[0] : raw;
    if (typeof first === 'string' && first.trim()) {
      const ip = first.split(',')[0].trim();
      if (ip) return ip.replace(/^::ffff:/i, '');
    }
  }
  const sock = req.socket.remoteAddress || 'unknown';
  return sock.replace(/^::ffff:/i, '');
}

const DEFAULT_MAKER_USERNAME = 'user-pscrappers';

function normalizeEnvCredentialValue(value: string | undefined): string {
  if (!value) return '';
  let trimmed = value
    .replace(/^\uFEFF/, '')
    .replace(/[\u200B-\u200D\u2060]/g, '')
    .trim();
  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"') && trimmed.length >= 2) ||
    (trimmed.startsWith("'") && trimmed.endsWith("'") && trimmed.length >= 2)
  ) {
    trimmed = trimmed.slice(1, -1).trim();
  }
  trimmed = trimmed.replace(/(?:\\r|\\n)+$/g, '').trim();
  // Safely normalize accidental shell-escaped scrypt\$salt\$key format
  if (trimmed.startsWith('scrypt\\$')) {
    trimmed = trimmed.replace(/\\\$/g, '$');
  }
  return trimmed;
}

function hasEnvCredentialsConfigured(): boolean {
  return Boolean(
    normalizeEnvCredentialValue(process.env.ADMIN_PASSWORD) &&
      normalizeEnvCredentialValue(process.env.MAIN_ADMIN_PASSWORD)
  );
}

function hasAnyEnvPasswordConfigured(): boolean {
  return Boolean(
    normalizeEnvCredentialValue(process.env.ADMIN_PASSWORD) ||
      normalizeEnvCredentialValue(process.env.MAIN_ADMIN_PASSWORD)
  );
}

type AuthDiagnosticCode =
  | 'INCORRECT_USERNAME'
  | 'INCORRECT_PASSWORD'
  | 'MISSING_DATABASE_CREDENTIALS'
  | 'DATABASE_CONNECTION_FAILURE'
  | 'INVALID_PASSWORD_HASH_FORMAT'
  | 'SESSION_CREATION_FAILURE';

type SystemDiagnosticCode =
  | 'SESSION_COOKIE_MISSING'
  | 'SESSION_VALIDATION_FAILED'
  | 'SESSION_VERSION_MISMATCH'
  | 'NEXT_NUMBER_API_FAILURE'
  | 'DATABASE_READ_FAILURE'
  | 'CERTIFICATE_RESERVATION_FAILURE'
  | 'CERTIFICATE_SAVE_FAILURE'
  | 'PDF_GENERATION_FAILURE'
  | 'SCRAP_ROUTE_PIN_FAILURE';

function sanitizeDiagnosticDetail(detail: string | undefined): string | undefined {
  if (!detail) return undefined;
  // Strip any accidental key/hash/token/cookie-like fragments before logging
  return detail
    .replace(/scrypt\$[^\s"'`]+/gi, '[REDACTED_HASH]')
    .replace(/Bearer\s+[A-Za-z0-9._-]+/gi, 'Bearer [REDACTED]')
    .replace(/ps_session=[^;\s]+/gi, 'ps_session=[REDACTED]')
    .replace(/ps_sr_auth=[^;\s]+/gi, 'ps_sr_auth=[REDACTED]')
    .replace(/sess_[0-9a-f]{12,}/gi, 'sess_[REDACTED]')
    .replace(/-----BEGIN [A-Z ]+-----[\s\S]*?-----END [A-Z ]+-----/g, '[REDACTED_KEY]')
    .slice(0, 220);
}

function logAuthDiagnostic(params: {
  role: UserRole;
  code: AuthDiagnosticCode;
  source?: 'supabase' | 'env' | 'env_bootstrap' | 'none';
  ip: string;
  detail?: string;
  storageMode?: string;
  databaseHost?: string | null;
  databaseSchema?: string | null;
  sessionVersion?: number;
  credentialsUpdatedAt?: string;
  staleEnvOverridePresent?: boolean;
}): void {
  const payload = {
    event: 'AUTH_FAILURE',
    timestamp: new Date().toISOString(),
    authEngineVersion: AUTH_ENGINE_VERSION,
    role: params.role,
    code: params.code,
    source: params.source ?? 'none',
    ip: params.ip,
    ...(params.storageMode ? { storageMode: params.storageMode } : {}),
    ...(params.databaseHost ? { databaseHost: params.databaseHost } : {}),
    ...(params.databaseSchema ? { databaseSchema: params.databaseSchema } : {}),
    ...(typeof params.sessionVersion === 'number' ? { sessionVersion: params.sessionVersion } : {}),
    ...(params.credentialsUpdatedAt ? { credentialsUpdatedAt: params.credentialsUpdatedAt } : {}),
    ...(typeof params.staleEnvOverridePresent === 'boolean'
      ? { staleEnvOverridePresent: params.staleEnvOverridePresent }
      : {}),
    ...(params.detail ? { detail: sanitizeDiagnosticDetail(params.detail) } : {}),
  };
  console.warn(`[AUTH_DIAGNOSTIC] ${JSON.stringify(payload)}`);
}

function logSystemDiagnostic(params: {
  code: SystemDiagnosticCode;
  route: string;
  ip: string;
  role?: UserRole;
  detail?: string;
}): void {
  const payload = {
    event: 'SYSTEM_DIAGNOSTIC',
    timestamp: new Date().toISOString(),
    code: params.code,
    route: params.route,
    ip: params.ip,
    ...(params.role ? { role: params.role } : {}),
    ...(params.detail ? { detail: sanitizeDiagnosticDetail(params.detail) } : {}),
  };
  console.warn(`[SYSTEM_DIAGNOSTIC] ${JSON.stringify(payload)}`);
}

function convertEnvSecretToScryptHash(rawEnv: string, varName: string): { ok: true; hash: string } | { ok: false; detail: string } {
  const normalized = normalizeEnvCredentialValue(rawEnv);
  if (!normalized) {
    return { ok: false, detail: `${varName}_empty` };
  }
  if (normalized.startsWith('scrypt$')) {
    const check = validateScryptHashFormat(normalized);
    if (!check.valid) {
      return { ok: false, detail: `${varName}_${check.reason}` };
    }
    return { ok: true, hash: normalized };
  }
  return { ok: true, hash: hashPassword(normalized) };
}

type AuthoritativeCredentialsResult =
  | { ok: true; creds: StoredCredentials | null; bootstrappedFromEnv: boolean }
  | { ok: false; code: 'DATABASE_CONNECTION_FAILURE' | 'INVALID_PASSWORD_HASH_FORMAT'; detail: string };

/**
 * Single source of truth for Maker & Main Core Admin authentication:
 * 1. Supabase `admins` row (`primary_credentials`) is authoritative whenever present.
 * 2. Environment variables (`ADMIN_PASSWORD`, `MAIN_ADMIN_PASSWORD`, etc.) are used ONLY
 *    for one-time initial bootstrap when `primary_credentials` does not yet exist.
 * 3. Bootstrap uses atomic `createCredentialsIfAbsent` so it can NEVER overwrite an existing
 *    valid credentials record, and stale env vars can NEVER override Supabase.
 */
async function resolveAuthoritativeCredentials(
  store: RegistryStore
): Promise<AuthoritativeCredentialsResult> {
  let existing: StoredCredentials | null = null;
  try {
    existing = await store.getCredentials();
  } catch (err) {
    return {
      ok: false,
      code: 'DATABASE_CONNECTION_FAILURE',
      detail: err instanceof Error ? err.message : 'Unable to read admins/primary_credentials',
    };
  }

  if (existing) {
    return { ok: true, creds: existing, bootstrappedFromEnv: false };
  }

  // No Supabase credentials row exists yet.
  // If env credentials are provided and storage is writable, perform a one-time atomic seed.
  if (store.mode === 'supabase_unconfigured' || !hasEnvCredentialsConfigured()) {
    return { ok: true, creds: null, bootstrappedFromEnv: false };
  }

  const makerHashRes = convertEnvSecretToScryptHash(process.env.ADMIN_PASSWORD || '', 'ADMIN_PASSWORD');
  if (!makerHashRes.ok) {
    return { ok: false, code: 'INVALID_PASSWORD_HASH_FORMAT', detail: makerHashRes.detail };
  }

  const mainHashRes = convertEnvSecretToScryptHash(process.env.MAIN_ADMIN_PASSWORD || '', 'MAIN_ADMIN_PASSWORD');
  if (!mainHashRes.ok) {
    return { ok: false, code: 'INVALID_PASSWORD_HASH_FORMAT', detail: mainHashRes.detail };
  }

  const rawProtected =
    normalizeEnvCredentialValue(process.env.ADMIN_PROTECTED_PASSWORD) ||
    normalizeEnvCredentialValue(process.env.ADMIN_DELETE_PASSWORD) ||
    normalizeEnvCredentialValue(process.env.MAIN_ADMIN_PASSWORD);
  const rawDelete =
    normalizeEnvCredentialValue(process.env.ADMIN_DELETE_PASSWORD) ||
    normalizeEnvCredentialValue(process.env.ADMIN_PROTECTED_PASSWORD) ||
    normalizeEnvCredentialValue(process.env.MAIN_ADMIN_PASSWORD);

  const protHashRes = convertEnvSecretToScryptHash(rawProtected, 'ADMIN_PROTECTED_PASSWORD');
  if (!protHashRes.ok) {
    return { ok: false, code: 'INVALID_PASSWORD_HASH_FORMAT', detail: protHashRes.detail };
  }
  const delHashRes = convertEnvSecretToScryptHash(rawDelete, 'ADMIN_DELETE_PASSWORD');
  if (!delHashRes.ok) {
    return { ok: false, code: 'INVALID_PASSWORD_HASH_FORMAT', detail: delHashRes.detail };
  }

  const now = new Date().toISOString();
  const seedCreds: StoredCredentials = {
    makerUsername: normalizeEnvCredentialValue(process.env.ADMIN_USERNAME) || DEFAULT_MAKER_USERNAME,
    makerPasswordHash: makerHashRes.hash,
    mainAdminPasswordHash: mainHashRes.hash,
    protectedPasswordHash: protHashRes.hash,
    deletePasswordHash: delHashRes.hash,
    sessionVersion: 1,
    bootstrappedAt: now,
    updatedAt: now,
  };

  try {
    const created = await store.createCredentialsIfAbsent(seedCreds);
    if (created) {
      await store.addAuditLog({
        id: generateRecordId('aud'),
        timestamp: now,
        actor: 'system-bootstrap',
        actorRole: 'main_admin',
        action: 'BOOTSTRAP_SECURITY',
        reason: 'One-time initial credentials seeded into Supabase PostgreSQL from server environment variables',
      });
      return { ok: true, creds: seedCreds, bootstrappedFromEnv: true };
    }
    // Another concurrent request created the row first; read the authoritative row
    const reloaded = await store.getCredentials();
    return { ok: true, creds: reloaded, bootstrappedFromEnv: false };
  } catch (err) {
    return {
      ok: false,
      code: 'DATABASE_CONNECTION_FAILURE',
      detail: err instanceof Error ? err.message : 'Failed to initialize credentials in Supabase PostgreSQL',
    };
  }
}

function formatCooldownText(retryAfterSeconds: number): string {
  if (retryAfterSeconds < 90) {
    return `${Math.max(1, retryAfterSeconds)} second(s)`;
  }
  return `${Math.ceil(retryAfterSeconds / 60)} minute(s)`;
}

type ConfiguredScrapRoutePin =
  | { configured: false }
  | {
      configured: true;
      valid: false;
      source: 'SCRAP_ROUTE_PIN' | 'SCRAP_ROUTE_PIN_HASH';
      reason: string;
    }
  | {
      configured: true;
      valid: true;
      source: 'SCRAP_ROUTE_PIN' | 'SCRAP_ROUTE_PIN_HASH';
      mode: 'plaintext';
      value: string;
    }
  | {
      configured: true;
      valid: true;
      source: 'SCRAP_ROUTE_PIN' | 'SCRAP_ROUTE_PIN_HASH';
      mode: 'scrypt';
      hash: string;
    };

function normalizeScrapRoutePinEnvValue(value: string | undefined): string {
  if (!value) return '';
  let cleaned = value
    .replace(/^\uFEFF/, '')
    .replace(/[\u200B-\u200D\u2060]/g, '')
    .trim();
  if (
    (cleaned.startsWith('"') && cleaned.endsWith('"') && cleaned.length >= 2) ||
    (cleaned.startsWith("'") && cleaned.endsWith("'") && cleaned.length >= 2)
  ) {
    cleaned = cleaned.slice(1, -1).trim();
  }
  // Strip trailing literal escaped \r or \n sequences occasionally added by CLI/dashboard copy-paste
  cleaned = cleaned.replace(/(?:\\r|\\n)+$/g, '').trim();
  // Safely normalize accidental shell-escaped scrypt\$salt\$key format
  if (cleaned.startsWith('scrypt\\$')) {
    cleaned = cleaned.replace(/\\\$/g, '$');
  }
  return cleaned;
}

function normalizeScrapRoutePinInput(raw: unknown): string {
  const str =
    typeof raw === 'string'
      ? raw
      : typeof raw === 'number' && Number.isFinite(raw)
        ? String(raw)
        : '';
  return str
    .replace(/^\uFEFF/, '')
    .replace(/[\u200B-\u200D\u2060]/g, '')
    .trim();
}

function getConfiguredScrapRoutePin(): ConfiguredScrapRoutePin {
  const primaryPin = normalizeScrapRoutePinEnvValue(process.env.SCRAP_ROUTE_PIN);
  const legacyHash = normalizeScrapRoutePinEnvValue(process.env.SCRAP_ROUTE_PIN_HASH);

  const source: 'SCRAP_ROUTE_PIN' | 'SCRAP_ROUTE_PIN_HASH' | null = primaryPin
    ? 'SCRAP_ROUTE_PIN'
    : legacyHash
      ? 'SCRAP_ROUTE_PIN_HASH'
      : null;
  const raw = primaryPin || legacyHash;

  if (!source || !raw) {
    return { configured: false };
  }

  if (raw.startsWith('scrypt$')) {
    const check = validateScryptHashFormat(raw);
    if (!check.valid) {
      return { configured: true, valid: false, source, reason: check.reason };
    }
    return { configured: true, valid: true, source, mode: 'scrypt', hash: raw };
  }

  return { configured: true, valid: true, source, mode: 'plaintext', value: raw };
}

function setSessionCookie(res: Response, token: string, maxAgeMs: number): void {
  res.cookie(SESSION_COOKIE_NAME, token, {
    httpOnly: true,
    secure: true,
    sameSite: 'none',
    partitioned: true,
    maxAge: maxAgeMs,
    path: '/',
  });
}

function clearSessionCookie(res: Response): void {
  res.clearCookie(SESSION_COOKIE_NAME, {
    httpOnly: true,
    secure: true,
    sameSite: 'none',
    partitioned: true,
    path: '/',
  });
}

function setScrapRouteCookie(res: Response, token: string, maxAgeMs: number): void {
  res.cookie(SCRAP_ROUTE_COOKIE_NAME, token, {
    httpOnly: true,
    secure: true,
    sameSite: 'none',
    partitioned: true,
    maxAge: maxAgeMs,
    path: '/',
  });
}

function clearScrapRouteCookie(res: Response): void {
  res.clearCookie(SCRAP_ROUTE_COOKIE_NAME, {
    httpOnly: true,
    secure: true,
    sameSite: 'none',
    partitioned: true,
    path: '/',
  });
}

function isScrapRouteAuthorized(req: Request, session: SessionInfo): boolean {
  if (
    typeof session.scrapRouteAuthorizedUntil === 'number' &&
    Date.now() < session.scrapRouteAuthorizedUntil
  ) {
    return true;
  }

  const candidates: string[] = [];
  const headerToken = req.headers['x-scrap-route-auth'];
  if (typeof headerToken === 'string' && headerToken.trim()) {
    candidates.push(headerToken.trim());
  }
  const cookieToken = req.cookies?.[SCRAP_ROUTE_COOKIE_NAME];
  if (typeof cookieToken === 'string' && cookieToken.trim()) {
    candidates.push(cookieToken.trim());
  }

  for (const token of candidates) {
    const check = verifyScrapRouteAuthToken(token, {
      sid: session.sid ?? '',
      username: session.username,
      sessionVersion: session.sessionVersion,
    });
    if (check.ok) return true;
  }
  return false;
}

async function issueServerSession(
  store: RegistryStore,
  res: Response,
  params: {
    username: string;
    role: UserRole;
    sessionVersion: number;
    ttlSeconds?: number;
    rememberMe?: boolean;
  }
): Promise<{ token: string; session: SessionInfo }> {
  const { token, session } = signSessionToken({
    username: params.username,
    role: params.role,
    sessionVersion: params.sessionVersion,
    ttlSeconds: params.ttlSeconds,
    rememberMe: params.rememberMe,
  });

  if (session.sid) {
    const record: StoredSession = {
      id: session.sid,
      username: session.username,
      role: session.role,
      sessionVersion: session.sessionVersion,
      issuedAt: session.issuedAt,
      expiresAt: session.expiresAt,
      revoked: false,
      rememberMe: Boolean(params.rememberMe),
    };
    await store.createSession(record);
  }

  setSessionCookie(res, token, session.expiresAt - session.issuedAt);
  return { token, session };
}

function extractSessionCandidates(req: Request): Array<{ source: 'bearer' | 'cookie'; token: string }> {
  const out: Array<{ source: 'bearer' | 'cookie'; token: string }> = [];
  const authHeader = req.headers.authorization;
  if (typeof authHeader === 'string' && authHeader.startsWith('Bearer ')) {
    const bearer = authHeader.slice(7).trim();
    if (bearer) out.push({ source: 'bearer', token: bearer });
  }
  const cookieToken = req.cookies?.[SESSION_COOKIE_NAME];
  if (typeof cookieToken === 'string' && cookieToken.trim()) {
    const trimmed = cookieToken.trim();
    if (!out.some((c) => c.token === trimmed)) {
      out.push({ source: 'cookie', token: trimmed });
    }
  }
  return out;
}

type SessionResolutionResult =
  | { ok: true; session: SessionInfo }
  | {
      ok: false;
      code:
        | 'SESSION_COOKIE_MISSING'
        | 'SESSION_VALIDATION_FAILED'
        | 'SESSION_VERSION_MISMATCH'
        | 'DATABASE_READ_FAILURE';
      httpStatus: 401 | 503;
      detail: string;
    };

async function resolveSessionDetailed(req: Request): Promise<SessionResolutionResult> {
  const candidates = extractSessionCandidates(req);
  if (candidates.length === 0) {
    return {
      ok: false,
      code: 'SESSION_COOKIE_MISSING',
      httpStatus: 401,
      detail: 'missing_session_cookie_and_bearer_header',
    };
  }

  const store = getStore();
  let expectedVersion = 1;
  try {
    const creds = await store.getCredentials();
    expectedVersion = creds?.sessionVersion ?? 1;
  } catch (err) {
    return {
      ok: false,
      code: 'DATABASE_READ_FAILURE',
      httpStatus: 503,
      detail: err instanceof Error ? err.message : 'Unable to read sessionVersion from database',
    };
  }

  let lastFailure: SessionResolutionResult = {
    ok: false,
    code: 'SESSION_VALIDATION_FAILED',
    httpStatus: 401,
    detail: 'invalid_session_token',
  };

  for (const candidate of candidates) {
    const verified = verifySessionTokenDetailed(candidate.token, expectedVersion);
    if (!verified.ok) {
      if (verified.reason === 'VERSION_MISMATCH') {
        lastFailure = {
          ok: false,
          code: 'SESSION_VERSION_MISMATCH',
          httpStatus: 401,
          detail: `${candidate.source}_session_version_mismatch`,
        };
      } else {
        lastFailure = {
          ok: false,
          code: 'SESSION_VALIDATION_FAILED',
          httpStatus: 401,
          detail: `${candidate.source}_${verified.reason.toLowerCase()}`,
        };
      }
      continue;
    }

    const session = verified.session;
    if (session.sid) {
      let stored: StoredSession | null = null;
      try {
        stored = await store.getSession(session.sid);
      } catch (err) {
        return {
          ok: false,
          code: 'DATABASE_READ_FAILURE',
          httpStatus: 503,
          detail: err instanceof Error ? err.message : 'Unable to verify session record in database',
        };
      }

      if (!stored) {
        lastFailure = {
          ok: false,
          code: 'SESSION_VALIDATION_FAILED',
          httpStatus: 401,
          detail: `${candidate.source}_server_session_not_found`,
        };
        continue;
      }
      if (stored.revoked) {
        lastFailure = {
          ok: false,
          code: 'SESSION_VALIDATION_FAILED',
          httpStatus: 401,
          detail: `${candidate.source}_server_session_revoked`,
        };
        continue;
      }
      if (Date.now() >= stored.expiresAt) {
        lastFailure = {
          ok: false,
          code: 'SESSION_VALIDATION_FAILED',
          httpStatus: 401,
          detail: `${candidate.source}_server_session_expired`,
        };
        continue;
      }
      if (stored.sessionVersion !== expectedVersion) {
        lastFailure = {
          ok: false,
          code: 'SESSION_VERSION_MISMATCH',
          httpStatus: 401,
          detail: `${candidate.source}_stored_session_version_mismatch`,
        };
        continue;
      }
      if (stored.role !== session.role || stored.username !== session.username) {
        lastFailure = {
          ok: false,
          code: 'SESSION_VALIDATION_FAILED',
          httpStatus: 401,
          detail: `${candidate.source}_server_session_principal_mismatch`,
        };
        continue;
      }
      if (stored.rememberMe !== undefined) {
        session.rememberMe = stored.rememberMe;
      }
      if (
        typeof stored.scrapRouteAuthorizedUntil === 'number' &&
        stored.scrapRouteAuthorizedUntil > Date.now()
      ) {
        session.scrapRouteAuthorizedUntil = stored.scrapRouteAuthorizedUntil;
      }
    }

    return { ok: true, session };
  }

  return lastFailure;
}

async function resolveSession(req: Request): Promise<SessionInfo | null> {
  const res = await resolveSessionDetailed(req);
  return res.ok ? res.session : null;
}

function csrfGuard(req: Request, res: Response, next: NextFunction): void {
  if (req.method === 'GET' || req.method === 'HEAD' || req.method === 'OPTIONS') {
    next();
    return;
  }
  // Allow cron route authenticated via Bearer CRON_SECRET
  if (req.path === '/cron/backup') {
    next();
    return;
  }

  const rawOrigin = req.headers.origin;
  const forwardedHost = req.headers['x-forwarded-host'];
  const rawHost =
    (typeof forwardedHost === 'string' && forwardedHost.split(',')[0].trim()) || req.headers.host;

  // Whenever Origin is present, enforce exact host match even if X-Requested-With is set.
  if (rawOrigin) {
    if (!rawHost) {
      res.status(403).json({ error: 'Cross-site request validation failed.' });
      return;
    }
    try {
      const originHost = new URL(rawOrigin).host;
      if (originHost === rawHost) {
        next();
        return;
      }
    } catch {
      // malformed Origin header — fall through to rejection
    }
    res.status(403).json({ error: 'Cross-site request validation failed.' });
    return;
  }

  const xrw = req.headers['x-requested-with'];
  if (typeof xrw === 'string' && xrw.toLowerCase() === 'xmlhttprequest') {
    next();
    return;
  }

  res.status(403).json({ error: 'Cross-site request validation failed.' });
}

async function requireAuth(req: AuthedRequest, res: Response, next: NextFunction): Promise<void> {
  const resolved = await resolveSessionDetailed(req);
  if (!resolved.ok) {
    logSystemDiagnostic({
      code: resolved.code,
      route: req.originalUrl,
      ip: getClientIp(req),
      detail: resolved.detail,
    });
    res.status(resolved.httpStatus).json({
      error:
        resolved.httpStatus === 503
          ? 'Unable to verify session with the database. Please retry.'
          : 'Authentication required. Please sign in.',
      code: resolved.code,
    });
    return;
  }
  req.session = resolved.session;
  next();
}

async function requireMainAdmin(req: AuthedRequest, res: Response, next: NextFunction): Promise<void> {
  const resolved = await resolveSessionDetailed(req);
  if (!resolved.ok) {
    logSystemDiagnostic({
      code: resolved.code,
      route: req.originalUrl,
      ip: getClientIp(req),
      detail: resolved.detail,
    });
    res.status(resolved.httpStatus).json({
      error:
        resolved.httpStatus === 503
          ? 'Unable to verify session with the database. Please retry.'
          : 'Authentication required.',
      code: resolved.code,
    });
    return;
  }
  if (resolved.session.role !== 'main_admin') {
    res.status(403).json({
      error: 'Forbidden: Main Core Admin authorization is required for this resource.',
    });
    return;
  }
  req.session = resolved.session;
  next();
}

function sanitizeText(val: unknown, maxLen: number): string {
  if (typeof val !== 'string') return '';
  return val.trim().replace(/\s+/g, ' ').slice(0, maxLen);
}

function parseBrandParam(raw: unknown): CertificateBrand | null {
  if (raw === undefined || raw === null || raw === '') return 'parivahan';
  if (raw === 'parivahan' || raw === 'scrap_route') return raw;
  return null;
}

function validateCertificatePayload(
  body: unknown,
  forcedBrand?: CertificateBrand
): { ok: true; data: CreateCertificateInput & { brand: CertificateBrand } } | { ok: false; error: string } {
  if (!body || typeof body !== 'object') {
    return { ok: false, error: 'Invalid request payload.' };
  }
  const b = body as Record<string, unknown>;

  let brand: CertificateBrand;
  if (forcedBrand) {
    brand = forcedBrand;
  } else {
    const parsedBrand = parseBrandParam(b.brand);
    if (!parsedBrand) {
      return { ok: false, error: 'Invalid certificate brand specified.' };
    }
    brand = parsedBrand;
  }

  const issueDate = sanitizeText(b.issueDate, 20);
  const handoverDate = sanitizeText(b.handoverDate, 20);
  const ownerName = sanitizeText(b.ownerName, 120);
  const ownerAddress = sanitizeText(b.ownerAddress, 300);
  const idProofType = sanitizeText(b.idProofType, 40) as IdProofType;
  const idProofNumber = sanitizeText(b.idProofNumber, 40).toUpperCase();
  const vehicleRegNumber = sanitizeText(b.vehicleRegNumber, 25).toUpperCase().replace(/\s+/g, '');
  const make = sanitizeText(b.make, 80);
  const model = sanitizeText(b.model, 80);
  const manufactureYear = Number(b.manufactureYear);
  const vehicleType = sanitizeText(b.vehicleType, 60);
  const vehicleCondition = sanitizeText(b.vehicleCondition, 80);
  const city = sanitizeText(b.city, 100);
  const chassisNumber = sanitizeText(b.chassisNumber, 40).toUpperCase().replace(/\s+/g, '');
  const engineNumber = sanitizeText(b.engineNumber, 40).toUpperCase().replace(/\s+/g, '');
  const unhideChassisEngine = b.unhideChassisEngine === true;
  const rtoAuthority = sanitizeText(b.rtoAuthority, 100);
  const remarks = sanitizeText(b.remarks, 400);
  const certificateNumber = b.certificateNumber ? sanitizeText(b.certificateNumber, 30).toUpperCase() : undefined;
  const scrappingRegNumber = b.scrappingRegNumber ? sanitizeText(b.scrappingRegNumber, 30).toUpperCase() : undefined;

  if (!/^\d{4}-\d{2}-\d{2}$/.test(issueDate)) {
    return { ok: false, error: 'Valid issue date (YYYY-MM-DD) is required.' };
  }
  if (!/^\d{4}-\d{2}-\d{2}$/.test(handoverDate)) {
    return { ok: false, error: 'Valid handover date (YYYY-MM-DD) is required.' };
  }
  if (ownerName.length < 2) {
    return { ok: false, error: 'Owner full name must be at least 2 characters.' };
  }
  if (idProofType && !VALID_ID_PROOFS.has(idProofType)) {
    return { ok: false, error: 'Please select a valid ID proof type or leave blank.' };
  }
  if (idProofNumber && idProofNumber.length < 4) {
    return { ok: false, error: 'If provided, ID proof number must be at least 4 characters.' };
  }
  if (vehicleRegNumber.length < 4) {
    return { ok: false, error: 'Valid RC Number / Vehicle Number is required.' };
  }
  if (make.length < 2 || model.length < 1) {
    return { ok: false, error: 'Make / Manufacturer and Model are required.' };
  }
  const currentYear = new Date().getFullYear();
  if (!Number.isInteger(manufactureYear) || manufactureYear < 1950 || manufactureYear > currentYear + 1) {
    return { ok: false, error: `Manufacture year must be between 1950 and ${currentYear + 1}.` };
  }
  if (chassisNumber.length < 6) {
    return { ok: false, error: 'Chassis number must be at least 6 characters.' };
  }
  if (engineNumber.length < 5) {
    return { ok: false, error: 'Engine number must be at least 5 characters.' };
  }
  if (certificateNumber && !isValidCertificateNumberFormat(certificateNumber, brand)) {
    return {
      ok: false,
      error:
        brand === 'scrap_route'
          ? 'Invalid Scrap Root certificate number format. Expected SR/YY/R[7 digits].'
          : 'Invalid certificate number format. Expected PS/YY/R[7 digits].',
    };
  }
  if (scrappingRegNumber && !isValidScrappingRegFormat(scrappingRegNumber, brand)) {
    return {
      ok: false,
      error:
        brand === 'scrap_route'
          ? 'Invalid Scrap Root scrapping registration number format. Expected SR-REG-[6 digits].'
          : 'Invalid scrapping registration number format. Expected REG-C[6 digits].',
    };
  }

  return {
    ok: true,
    data: {
      brand,
      certificateNumber,
      scrappingRegNumber,
      issueDate,
      handoverDate,
      ownerName,
      ownerAddress,
      idProofType: idProofNumber ? (idProofType || 'Aadhaar Card') : idProofType,
      idProofNumber,
      vehicleRegNumber,
      make,
      model,
      manufactureYear,
      ...(vehicleType ? { vehicleType } : {}),
      ...(vehicleCondition ? { vehicleCondition } : {}),
      ...(city ? { city } : {}),
      chassisNumber,
      engineNumber,
      unhideChassisEngine,
      rtoAuthority,
      remarks,
    },
  };
}

async function verifyProtectedPassword(password: string, mode: 'edit' | 'delete'): Promise<boolean> {
  const store = getStore();
  const credRes = await resolveAuthoritativeCredentials(store);
  if (!credRes.ok || !credRes.creds) return false;
  const creds = credRes.creds;
  const targetHash =
    mode === 'delete'
      ? creds.deletePasswordHash || creds.protectedPasswordHash
      : creds.protectedPasswordHash || creds.deletePasswordHash;
  if (!targetHash) return false;
  return verifyPassword(password, targetHash);
}

export function createApiApp(): express.Express {
  const app = express();
  app.set('trust proxy', 1);
  app.disable('x-powered-by');

  // Correlation ID & Security headers (iframe-compatible for AI Studio preview, strict everywhere else)
  app.use((req, res, next) => {
    const incomingId = req.headers['x-request-id'];
    const requestId =
      typeof incomingId === 'string' && /^[A-Za-z0-9._-]{8,64}$/.test(incomingId.trim())
        ? incomingId.trim()
        : `req_${generateRecordId('id')}`;
    (req as Request & { requestId?: string }).requestId = requestId;
    res.setHeader('X-Request-Id', requestId);
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader('Permissions-Policy', 'camera=(self), microphone=(), geolocation=()');
    const forwardedProto = req.headers['x-forwarded-proto'];
    if (req.secure || (typeof forwardedProto === 'string' && forwardedProto.split(',')[0].trim() === 'https')) {
      res.setHeader('Strict-Transport-Security', 'max-age=63072000; includeSubDomains; preload');
    }
    next();
  });

  app.use(cookieParser());
  app.use(express.json({ limit: '512kb' }));
  // Defensive serverless body normalizer: handles pre-buffered string/Buffer JSON payloads on Vercel
  app.use((req, _res, next) => {
    if (typeof req.body === 'string' && req.body.trim().startsWith('{')) {
      try {
        const parsed = JSON.parse(req.body);
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          req.body = parsed;
        }
      } catch {
        // leave body as-is; route validation will handle it
      }
    } else if (Buffer.isBuffer(req.body)) {
      const text = req.body.toString('utf8').trim();
      if (text.startsWith('{')) {
        try {
          const parsed = JSON.parse(text);
          if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
            req.body = parsed;
          }
        } catch {
          // leave body as-is
        }
      }
    }
    next();
  });

  const router = express.Router();
  const numberReservationLedger = createNumberReservationLedger();

  // Express 4 does not catch rejected promises from async handlers automatically.
  // Wrap router registration methods so every async handler/middleware forwards errors to next(err).
  const wrapAsyncHandler = (fn: unknown): unknown => {
    if (typeof fn !== 'function' || fn.length >= 4) return fn;
    return function wrappedHandler(req: Request, res: Response, next: NextFunction) {
      try {
        const result = (fn as (r: Request, s: Response, n: NextFunction) => unknown)(req, res, next);
        if (result && typeof (result as Promise<unknown>).catch === 'function') {
          (result as Promise<unknown>).catch(next);
        }
      } catch (err) {
        next(err);
      }
    };
  };

  for (const method of ['get', 'post', 'put', 'patch', 'delete', 'all'] as const) {
    const orig = router[method].bind(router) as (...args: unknown[]) => unknown;
    (router as unknown as Record<string, (...args: unknown[]) => unknown>)[method] = (
      path: unknown,
      ...handlers: unknown[]
    ) => orig(path, ...handlers.map(wrapAsyncHandler));
  }

  // No-store caching on all API routes
  router.use((_req, res, next) => {
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
    next();
  });

  router.use(csrfGuard);

  // ==========================================================================
  // PUBLIC ENDPOINTS
  // ==========================================================================
  router.get('/health', async (_req, res) => {
    const store = getStore();
    const probe = await store.ping();
    res.status(probe.ok ? 200 : 503).json({
      status: probe.ok ? 'ok' : 'degraded',
      timestamp: new Date().toISOString(),
      authEngineVersion: AUTH_ENGINE_VERSION,
      deploymentCommit: process.env.VERCEL_GIT_COMMIT_SHA?.trim().slice(0, 7) || null,
      storageMode: store.mode,
      databaseConnected: store.mode === 'supabase' ? probe.ok : false,
      databaseHost: store.databaseHost,
      databaseSchema: store.databaseSchema,
      latencyMs: probe.latencyMs,
      storageMessage: probe.message,
      missingDatabaseEnvVars: store.missingEnvVars ?? [],
      envCredentialsConfigured: hasEnvCredentialsConfigured(),
      sessionSecretConfigured: getSessionSecretStatus().status === 'configured',
      sessionSecretStrongHex64: getSessionSecretStatus().strongHex64,
      strictSessionSecretRequired: isStrictSessionSecretRequired(),
      scrapRoutePinConfigured: getConfiguredScrapRoutePin().configured,
      driveConfigured: isDriveConfigured(),
    });
  });

  router.get('/auth/status', async (req, res) => {
    const store = getStore();
    const [creds, settings, session] = await Promise.all([
      store.getCredentials(),
      store.getSettings(),
      resolveSession(req),
    ]);
    const envConfigured = hasEnvCredentialsConfigured();
    const requiresBootstrap =
      store.mode !== 'supabase_unconfigured' && !hasAnyEnvPasswordConfigured() && !creds;
    const pinConfig = getConfiguredScrapRoutePin();
    const scrapRoutePinStatus: 'configured' | 'missing' | 'invalid_format' = !pinConfig.configured
      ? 'missing'
      : pinConfig.valid
        ? 'configured'
        : 'invalid_format';

    const payload: AuthStatusResponse = {
      requiresBootstrap,
      envConfigured,
      storageMode: store.mode,
      missingDatabaseEnvVars: store.missingEnvVars,
      databaseHost: store.databaseHost,
      databaseSchema: store.databaseSchema,
      session,
      facilityName: settings.facilityName,
      publicDomain: settings.publicDomain,
      authorizedSignatory: settings.authorizedSignatory,
      signatoryDesignation: settings.signatoryDesignation,
      scrapRoutePinConfigured: pinConfig.configured && pinConfig.valid,
      scrapRoutePinStatus,
      scrapRouteAuthorized: session ? isScrapRouteAuthorized(req, session) : false,
    };
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
    res.json(payload);
  });

  // One-time secure first-run credential initialization (locked immediately once claimed or when env vars exist)
  router.post('/auth/bootstrap', async (req, res) => {
    const store = getStore();
    if (hasEnvCredentialsConfigured() || hasAnyEnvPasswordConfigured()) {
      res.status(403).json({
        error: 'Credentials are managed via server environment variables. First-run setup is disabled.',
      });
      return;
    }

    const existing = await store.getCredentials();
    if (existing) {
      res.status(403).json({ error: 'System security credentials have already been initialized.' });
      return;
    }

    const body = (req.body ?? {}) as Record<string, unknown>;
    const makerUsername = normalizeAuthUsernameInput(body.makerUsername);
    const makerPassword = normalizeAuthPasswordInput(body.makerPassword);
    const mainAdminPassword = normalizeAuthPasswordInput(body.mainAdminPassword);
    const protectedPassword = normalizeAuthPasswordInput(body.protectedPassword);
    const rawDeletePassword = normalizeAuthPasswordInput(body.deletePassword);
    const deletePassword = rawDeletePassword.length > 0 ? rawDeletePassword : protectedPassword;

    if (makerUsername.length < 3 || !/^[a-zA-Z0-9._-]+$/.test(makerUsername)) {
      res.status(400).json({
        error: 'Maker username must be 3–60 characters (letters, numbers, dot, underscore, hyphen).',
      });
      return;
    }
    if (makerPassword.length < 8 || mainAdminPassword.length < 8 || protectedPassword.length < 8) {
      res.status(400).json({
        error: 'All security passwords (Maker, Main Core Admin, Protected Action) must be at least 8 characters.',
      });
      return;
    }

    const now = new Date().toISOString();
    const creds: StoredCredentials = {
      makerUsername,
      makerPasswordHash: hashPassword(makerPassword),
      mainAdminPasswordHash: hashPassword(mainAdminPassword),
      protectedPasswordHash: hashPassword(protectedPassword),
      deletePasswordHash: hashPassword(deletePassword),
      sessionVersion: 1,
      bootstrappedAt: now,
      updatedAt: now,
    };

    const created = await store.createCredentialsIfAbsent(creds);
    if (!created) {
      res.status(403).json({ error: 'System security credentials have already been initialized.' });
      return;
    }

    await store.addAuditLog({
      id: generateRecordId('aud'),
      timestamp: now,
      actor: makerUsername,
      actorRole: 'main_admin',
      action: 'BOOTSTRAP_SECURITY',
      ipAddress: getClientIp(req),
      reason: 'Initial security credentials initialized with salted scrypt hashes',
    });

    res.status(201).json({
      success: true,
      makerUsername,
      message: 'Security credentials initialized. You may now sign in.',
    });
  });

  // Certificate Maker Login (Authoritative Source: Supabase admins table)
  router.post('/auth/login', async (req, res) => {
    const store = getStore();
    const ip = getClientIp(req);
    const body = (req.body ?? {}) as Record<string, unknown>;
    const username = normalizeAuthUsernameInput(body.username);
    const password = normalizeAuthPasswordInput(body.password);
    const rememberMe = body.rememberMe === true;

    const rateKey = `maker:${ip}:${username.toLowerCase()}`;
    const limit = await checkRateLimitShared(store, rateKey);
    if (!limit.allowed) {
      res.status(429).json({
        error: `Too many failed login attempts. Please wait ${formatCooldownText(limit.retryAfterSeconds)} before trying again.`,
        code: 'RATE_LIMITED',
        retryAfterSeconds: limit.retryAfterSeconds,
      });
      return;
    }

    const credResult = await resolveAuthoritativeCredentials(store);
    if (!credResult.ok) {
      logAuthDiagnostic({
        role: 'maker',
        code: credResult.code,
        source: 'supabase',
        ip,
        detail: credResult.detail,
      });
      res.status(credResult.code === 'DATABASE_CONNECTION_FAILURE' ? 503 : 500).json({
        error:
          credResult.code === 'DATABASE_CONNECTION_FAILURE'
            ? 'Unable to reach the authentication database. Please retry or contact your administrator.'
            : 'Authentication configuration error. Please contact your administrator.',
      });
      return;
    }

    const creds = credResult.creds;
    if (!creds || !creds.makerUsername || !creds.makerPasswordHash) {
      logAuthDiagnostic({
        role: 'maker',
        code: 'MISSING_DATABASE_CREDENTIALS',
        source: 'supabase',
        ip,
        detail: !creds ? 'admins/primary_credentials_not_found' : 'maker_credential_field_missing',
      });
      res.status(503).json({
        error: 'System credentials are not initialized yet. Complete first-run setup first.',
      });
      return;
    }

    // Validate stored scrypt hash format before verifying password
    const hashCheck = validateScryptHashFormat(creds.makerPasswordHash);
    if (!hashCheck.valid) {
      logAuthDiagnostic({
        role: 'maker',
        code: 'INVALID_PASSWORD_HASH_FORMAT',
        source: 'supabase',
        ip,
        detail: `supabase_makerPasswordHash_${hashCheck.reason}`,
      });
      res.status(500).json({
        error: 'Authentication credential verification error. Please contact your administrator.',
      });
      return;
    }

    // Authoritative check strictly against Supabase admins/primary_credentials
    // (never silently overridden by a stale ADMIN_PASSWORD or ADMIN_USERNAME env var)
    const expectedUsername = normalizeAuthUsernameInput(creds.makerUsername);
    const usernameMatches = timingSafeStringEqual(
      username.toLowerCase(),
      expectedUsername.toLowerCase()
    );
    const passwordMatches = verifyPassword(password, creds.makerPasswordHash);

    if (!usernameMatches || !passwordMatches) {
      const failureCode: AuthDiagnosticCode = !usernameMatches
        ? 'INCORRECT_USERNAME'
        : 'INCORRECT_PASSWORD';
      logAuthDiagnostic({
        role: 'maker',
        code: failureCode,
        source: 'supabase',
        ip,
        storageMode: store.mode,
        databaseHost: store.databaseHost,
        databaseSchema: store.databaseSchema,
        sessionVersion: creds.sessionVersion,
        credentialsUpdatedAt: creds.updatedAt,
        staleEnvOverridePresent: Boolean(
          normalizeEnvCredentialValue(process.env.ADMIN_PASSWORD) ||
            normalizeEnvCredentialValue(process.env.ADMIN_USERNAME)
        ),
        detail: !usernameMatches
          ? `providedLen=${username.length},expectedLen=${expectedUsername.length}`
          : 'scrypt_digest_mismatch',
      });
      const failState = await recordAuthFailureShared(store, rateKey, 'maker');
      try {
        await store.addAuditLog({
          id: generateRecordId('aud'),
          timestamp: new Date().toISOString(),
          actor: username || 'unknown',
          actorRole: 'maker',
          action: 'LOGIN_FAILED',
          ipAddress: ip,
          reason:
            failureCode === 'INCORRECT_USERNAME'
              ? 'Invalid Certificate Maker username'
              : 'Invalid Certificate Maker password',
          metadata: { diagnosticCode: failureCode, authSource: 'supabase' },
        });
      } catch {
        // Do not mask auth failure with an audit write error
      }
      res.status(401).json({
        error: failState.locked
          ? `Account login temporarily locked for ${formatCooldownText(failState.retryAfterSeconds)} due to multiple failed attempts.`
          : `Invalid username or password. (${failState.remainingAttempts} attempt(s) remaining)`,
        code: failState.locked ? 'ACCOUNT_TEMPORARILY_LOCKED' : 'INVALID_CREDENTIALS',
        ...(failState.locked ? { retryAfterSeconds: failState.retryAfterSeconds } : {}),
      });
      return;
    }

    let token: string;
    let session: SessionInfo;
    try {
      const sessionVersion = creds.sessionVersion ?? 1;
      const issued = await issueServerSession(store, res, {
        username: expectedUsername,
        role: 'maker',
        sessionVersion,
        ttlSeconds: rememberMe ? REMEMBER_ME_TTL_SECONDS : undefined,
        rememberMe,
      });
      if (req.cookies?.[SCRAP_ROUTE_COOKIE_NAME]) {
        clearScrapRouteCookie(res);
      }
      token = issued.token;
      session = issued.session;
    } catch (err) {
      const errCode = (err as { code?: string })?.code;
      const isSecretConfigError = errCode === 'SESSION_SECRET_INVALID_OR_MISSING';
      logAuthDiagnostic({
        role: 'maker',
        code: 'SESSION_CREATION_FAILURE',
        source: 'supabase',
        ip,
        detail: isSecretConfigError
          ? 'session_secret_invalid_or_missing'
          : err instanceof Error
            ? err.message
            : 'Unable to create session token',
      });
      res.status(isSecretConfigError ? 503 : 500).json({
        error: isSecretConfigError
          ? 'Authentication service requires a valid 64-character hexadecimal ADMIN_SESSION_SECRET.'
          : 'Unable to establish an authenticated session. Please try again.',
        ...(isSecretConfigError ? { code: 'SESSION_SECRET_INVALID_OR_MISSING' } : {}),
      });
      return;
    }

    await clearAuthFailuresShared(store, rateKey, limit.hasSharedRecord);
    try {
      await store.addAuditLog({
        id: generateRecordId('aud'),
        timestamp: new Date().toISOString(),
        actor: expectedUsername,
        actorRole: 'maker',
        action: 'LOGIN_SUCCESS',
        ipAddress: ip,
        metadata: { authSource: 'supabase', rememberMe },
      });
    } catch (err) {
      logAuthDiagnostic({
        role: 'maker',
        code: 'DATABASE_CONNECTION_FAILURE',
        source: 'supabase',
        ip,
        detail: `audit_log_write_warning:${err instanceof Error ? err.message : 'unknown'}`,
      });
    }

    res.json({ session, token });
  });

  // Main Core Admin Separate Unlock (Authoritative Source: Supabase admins table)
  router.post('/auth/admin-unlock', async (req, res) => {
    const store = getStore();
    const ip = getClientIp(req);
    const rateKey = `main_admin:${ip}`;
    const limit = await checkRateLimitShared(store, rateKey);
    if (!limit.allowed) {
      res.status(429).json({
        error: `Main Core Admin unlock throttled. Try again in ${formatCooldownText(limit.retryAfterSeconds)}.`,
        code: 'RATE_LIMITED',
        retryAfterSeconds: limit.retryAfterSeconds,
      });
      return;
    }

    const body = (req.body ?? {}) as Record<string, unknown>;
    const password = normalizeAuthPasswordInput(body.password);

    const credResult = await resolveAuthoritativeCredentials(store);
    if (!credResult.ok) {
      logAuthDiagnostic({
        role: 'main_admin',
        code: credResult.code,
        source: 'supabase',
        ip,
        detail: credResult.detail,
      });
      res.status(credResult.code === 'DATABASE_CONNECTION_FAILURE' ? 503 : 500).json({
        error:
          credResult.code === 'DATABASE_CONNECTION_FAILURE'
            ? 'Unable to reach the authentication database. Please retry.'
            : 'Authentication configuration error. Please contact your administrator.',
      });
      return;
    }

    const creds = credResult.creds;
    if (!creds || !creds.mainAdminPasswordHash) {
      logAuthDiagnostic({
        role: 'main_admin',
        code: 'MISSING_DATABASE_CREDENTIALS',
        source: 'supabase',
        ip,
        detail: !creds ? 'admins/primary_credentials_not_found' : 'mainAdminPasswordHash_missing',
      });
      res.status(503).json({
        error: 'Main Core Admin password is not configured yet. Complete first-run setup or run local auth recovery.',
      });
      return;
    }

    const hashCheck = validateScryptHashFormat(creds.mainAdminPasswordHash);
    if (!hashCheck.valid) {
      logAuthDiagnostic({
        role: 'main_admin',
        code: 'INVALID_PASSWORD_HASH_FORMAT',
        source: 'supabase',
        ip,
        detail: `supabase_mainAdminPasswordHash_${hashCheck.reason}`,
      });
      res.status(500).json({
        error: 'Main Core Admin credential format error. Please run secure local recovery.',
      });
      return;
    }

    // Authoritative check strictly against Supabase admins/primary_credentials.mainAdminPasswordHash
    // (never silently overridden by stale MAIN_ADMIN_PASSWORD or ADMIN_PROTECTED_PASSWORD env vars)
    const passwordMatches = verifyPassword(password, creds.mainAdminPasswordHash);
    if (!passwordMatches) {
      logAuthDiagnostic({
        role: 'main_admin',
        code: 'INCORRECT_PASSWORD',
        source: 'supabase',
        ip,
        storageMode: store.mode,
        databaseHost: store.databaseHost,
        databaseSchema: store.databaseSchema,
        sessionVersion: creds.sessionVersion,
        credentialsUpdatedAt: creds.updatedAt,
        staleEnvOverridePresent: Boolean(
          normalizeEnvCredentialValue(process.env.MAIN_ADMIN_PASSWORD)
        ),
        detail: 'main_admin_scrypt_digest_mismatch',
      });
      const failState = await recordAuthFailureShared(store, rateKey, 'main_admin');
      try {
        await store.addAuditLog({
          id: generateRecordId('aud'),
          timestamp: new Date().toISOString(),
          actor: 'Main Core Admin',
          actorRole: 'main_admin',
          action: 'ADMIN_UNLOCK_FAILED',
          ipAddress: ip,
          reason: 'Invalid Main Core Admin unlock password',
          metadata: { diagnosticCode: 'INCORRECT_PASSWORD', authSource: 'supabase' },
        });
      } catch {
        // non-fatal
      }
      res.status(401).json({
        error: failState.locked
          ? `Main Core Admin unlock paused for ${formatCooldownText(failState.retryAfterSeconds)} due to repeated failed attempts.`
          : `Invalid Main Core Admin password. (${failState.remainingAttempts} attempt(s) remaining)`,
        code: failState.locked ? 'ACCOUNT_TEMPORARILY_LOCKED' : 'INVALID_CREDENTIALS',
        ...(failState.locked ? { retryAfterSeconds: failState.retryAfterSeconds } : {}),
      });
      return;
    }

    let token: string;
    let session: SessionInfo;
    try {
      const sessionVersion = creds.sessionVersion ?? 1;
      const issued = await issueServerSession(store, res, {
        username: 'Main Core Admin',
        role: 'main_admin',
        sessionVersion,
      });
      if (req.cookies?.[SCRAP_ROUTE_COOKIE_NAME]) {
        clearScrapRouteCookie(res);
      }
      token = issued.token;
      session = issued.session;
    } catch (err) {
      const errCode = (err as { code?: string })?.code;
      const isSecretConfigError = errCode === 'SESSION_SECRET_INVALID_OR_MISSING';
      logAuthDiagnostic({
        role: 'main_admin',
        code: 'SESSION_CREATION_FAILURE',
        source: 'supabase',
        ip,
        detail: isSecretConfigError
          ? 'session_secret_invalid_or_missing'
          : err instanceof Error
            ? err.message
            : 'Unable to create admin session token',
      });
      res.status(isSecretConfigError ? 503 : 500).json({
        error: isSecretConfigError
          ? 'Authentication service requires a valid 64-character hexadecimal ADMIN_SESSION_SECRET.'
          : 'Unable to establish an authenticated session. Please try again.',
        ...(isSecretConfigError ? { code: 'SESSION_SECRET_INVALID_OR_MISSING' } : {}),
      });
      return;
    }

    await clearAuthFailuresShared(store, rateKey, limit.hasSharedRecord);
    try {
      await store.addAuditLog({
        id: generateRecordId('aud'),
        timestamp: new Date().toISOString(),
        actor: 'Main Core Admin',
        actorRole: 'main_admin',
        action: 'ADMIN_UNLOCK_SUCCESS',
        ipAddress: ip,
        metadata: { authSource: 'supabase' },
      });
    } catch {
      // non-fatal
    }

    res.json({ session, token });
  });

  router.post('/auth/logout', async (req, res) => {
    const store = getStore();
    const resolved = await resolveSessionDetailed(req);
    clearSessionCookie(res);
    clearScrapRouteCookie(res);
    if (resolved.ok) {
      const session = resolved.session;
      if (session.sid) {
        try {
          await store.revokeSession(session.sid);
        } catch (err) {
          logSystemDiagnostic({
            code: 'DATABASE_READ_FAILURE',
            route: req.originalUrl,
            ip: getClientIp(req),
            role: session.role,
            detail: `logout_revoke_failed:${err instanceof Error ? err.message : 'unknown'}`,
          });
        }
      }
      try {
        await store.addAuditLog({
          id: generateRecordId('aud'),
          timestamp: new Date().toISOString(),
          actor: session.username,
          actorRole: session.role,
          action: 'LOGOUT',
          ipAddress: getClientIp(req),
        });
      } catch {
        // non-fatal
      }
    }
    res.json({ success: true });
  });

  // Server-side Scrap Root Private PIN Verification (Constant-Time Comparison + Rate Limited)
  router.post('/auth/scrap-route/verify-pin', requireAuth, async (req: AuthedRequest, res) => {
    const store = getStore();
    const session = req.session!;
    const ip = getClientIp(req);
    const rateKey = `scrap_route_pin:${ip}:${session.username.toLowerCase()}`;

    const limit = await checkRateLimitShared(store, rateKey);
    if (!limit.allowed) {
      res.status(429).json({
        error: `Too many failed Scrap Root PIN attempts. Please wait ${formatCooldownText(limit.retryAfterSeconds)} before trying again.`,
        code: 'SCRAP_ROUTE_PIN_RATE_LIMITED',
        retryAfterSeconds: limit.retryAfterSeconds,
      });
      return;
    }

    const pinConfig = getConfiguredScrapRoutePin();
    if (!pinConfig.configured) {
      logSystemDiagnostic({
        code: 'SCRAP_ROUTE_PIN_FAILURE',
        route: req.originalUrl,
        ip,
        role: session.role,
        detail: 'unconfigured_env_SCRAP_ROUTE_PIN',
      });
      res.status(503).json({
        error:
          'SCRAP_ROUTE_PIN is not configured on this server. Add SCRAP_ROUTE_PIN in your server environment variables and redeploy.',
        code: 'SCRAP_ROUTE_PIN_UNCONFIGURED',
      });
      return;
    }
    if (!pinConfig.valid) {
      logSystemDiagnostic({
        code: 'SCRAP_ROUTE_PIN_FAILURE',
        route: req.originalUrl,
        ip,
        role: session.role,
        detail: `invalid_config:source=${pinConfig.source},reason=${pinConfig.reason}`,
      });
      res.status(500).json({
        error:
          'SCRAP_ROUTE_PIN configuration format is invalid. Set either a plain PIN or a valid salted scrypt$salt$key hash in your server environment variables and redeploy.',
        code: 'SCRAP_ROUTE_PIN_INVALID_CONFIG',
      });
      return;
    }

    const body = (req.body ?? {}) as Record<string, unknown>;
    const pin = normalizeScrapRoutePinInput(body.pin);
    if (!pin) {
      res.status(400).json({
        error: 'Please enter the Scrap Root PIN.',
        code: 'SCRAP_ROUTE_PIN_EMPTY',
      });
      return;
    }

    const matches =
      pinConfig.mode === 'scrypt'
        ? verifyPassword(pin, pinConfig.hash)
        : timingSafeStringEqual(pin, pinConfig.value);

    if (!matches) {
      const failState = await recordAuthFailureShared(store, rateKey, 'scrap_route_pin');
      logSystemDiagnostic({
        code: 'SCRAP_ROUTE_PIN_FAILURE',
        route: req.originalUrl,
        ip,
        role: session.role,
        detail: `mismatch:source=${pinConfig.source},mode=${pinConfig.mode}`,
      });
      try {
        await store.addAuditLog({
          id: generateRecordId('aud'),
          timestamp: new Date().toISOString(),
          actor: session.username,
          actorRole: session.role,
          action: 'SCRAP_ROUTE_PIN_FAILED',
          ipAddress: ip,
          reason: 'Invalid Scrap Root PIN provided',
        });
      } catch {
        // non-fatal
      }
      res.status(401).json({
        error: failState.locked
          ? `Scrap Root PIN verification paused for ${formatCooldownText(failState.retryAfterSeconds)} due to multiple failed attempts.`
          : `Invalid Scrap Root PIN. (${failState.remainingAttempts} attempt(s) remaining)`,
        code: failState.locked ? 'SCRAP_ROUTE_PIN_RATE_LIMITED' : 'SCRAP_ROUTE_PIN_INVALID',
        ...(failState.locked ? { retryAfterSeconds: failState.retryAfterSeconds } : {}),
      });
      return;
    }

    await clearAuthFailuresShared(store, rateKey, limit.hasSharedRecord);

    // Keep Scrap Root authorization active for the full remaining lifetime of the authenticated session
    const sessionBoundExpiresAt =
      typeof session.expiresAt === 'number' && session.expiresAt > Date.now()
        ? session.expiresAt
        : Date.now() + SCRAP_ROUTE_AUTH_TTL_SECONDS * 1000;
    const { token, expiresAt } = signScrapRouteAuthToken({
      sid: session.sid ?? '',
      username: session.username,
      sessionVersion: session.sessionVersion,
      expiresAt: sessionBoundExpiresAt,
    });

    if (session.sid) {
      try {
        await store.updateSessionScrapRouteAuth(session.sid, expiresAt);
      } catch {
        // HMAC-signed HttpOnly cookie + header token remains valid even if session doc update encounters a transient issue
      }
    }

    setScrapRouteCookie(res, token, Math.max(1000, expiresAt - Date.now()));
    try {
      await store.addAuditLog({
        id: generateRecordId('aud'),
        timestamp: new Date().toISOString(),
        actor: session.username,
        actorRole: session.role,
        action: 'SCRAP_ROUTE_PIN_VERIFIED',
        ipAddress: ip,
        metadata: { brand: 'scrap_route' },
      });
    } catch {
      // non-fatal
    }

    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
    res.json({
      authorized: true,
      expiresAt,
      scrapRouteToken: token,
      message: 'Scrap Root PIN verified. Scrap Root certificate issuance is now unlocked for this session.',
    });
  });

  // Lock Scrap Root issuance mode without signing out of the Maker session
  router.post('/auth/scrap-route/lock', requireAuth, async (req: AuthedRequest, res) => {
    const store = getStore();
    const session = req.session!;
    clearScrapRouteCookie(res);
    if (session.sid) {
      try {
        await store.updateSessionScrapRouteAuth(session.sid, null);
      } catch {
        // non-fatal
      }
    }
    try {
      await store.addAuditLog({
        id: generateRecordId('aud'),
        timestamp: new Date().toISOString(),
        actor: session.username,
        actorRole: session.role,
        action: 'SCRAP_ROUTE_LOCKED',
        ipAddress: getClientIp(req),
        metadata: { brand: 'scrap_route' },
      });
    } catch {
      // non-fatal
    }
    res.json({ authorized: false });
  });

  // Public QR & Certificate Number Verification (No Login Required, Strictly Masked PII, Rate-Limited)
  const VERIFY_WINDOW_MS = 60_000;
  const VERIFY_MAX_PER_WINDOW = 120;
  const verifyBuckets = new Map<string, number[]>();

  router.get('/verify', async (req, res) => {
    const store = getStore();
    const certNumber = sanitizeText(req.query.certificateNumber, 40).toUpperCase();
    const qrToken = sanitizeText(req.query.token, 128);
    const checkedAt = new Date().toISOString();

    const ipKey = getClientIp(req);
    const nowMs = Date.now();
    const existingHits = verifyBuckets.get(ipKey) ?? [];
    const recentHits = existingHits.filter((ts) => nowMs - ts < VERIFY_WINDOW_MS);
    if (recentHits.length >= VERIFY_MAX_PER_WINDOW) {
      const oldest = recentHits[0] ?? nowMs;
      const retryAfterSec = Math.max(1, Math.ceil((oldest + VERIFY_WINDOW_MS - nowMs) / 1000));
      res.setHeader('Retry-After', String(retryAfterSec));
      res.status(429).json({
        found: false,
        verified: false,
        unavailable: true,
        integrityMatch: false,
        tokenMatch: null,
        certificateNumber: certNumber || undefined,
        checkedAt,
        message: `Too many verification requests from this network. Please wait ${retryAfterSec} seconds and retry.`,
      } satisfies PublicVerificationResult);
      return;
    }
    recentHits.push(nowMs);
    verifyBuckets.set(ipKey, recentHits);
    if (verifyBuckets.size > 2000) {
      for (const [k, hits] of verifyBuckets.entries()) {
        if (!hits.some((ts) => nowMs - ts < VERIFY_WINDOW_MS)) {
          verifyBuckets.delete(k);
        }
      }
      while (verifyBuckets.size > 5000) {
        const oldestKey = verifyBuckets.keys().next().value;
        if (oldestKey === undefined) break;
        verifyBuckets.delete(oldestKey);
      }
    }

    if (!certNumber) {
      res.status(400).json({
        found: false,
        verified: false,
        unavailable: false,
        integrityMatch: false,
        tokenMatch: null,
        checkedAt,
        message: 'Certificate number query parameter is required.',
      } satisfies PublicVerificationResult);
      return;
    }

    let cert: CertificateRecord | null;
    try {
      cert = await store.getCertificateByNumber(certNumber);
    } catch (err) {
      logSystemDiagnostic({
        code: 'DATABASE_READ_FAILURE',
        route: req.originalUrl,
        ip: getClientIp(req),
        detail: err instanceof Error ? err.message : 'verify_database_unreachable',
      });
      res.status(503).json({
        found: false,
        verified: false,
        unavailable: true,
        integrityMatch: false,
        tokenMatch: null,
        certificateNumber: certNumber,
        checkedAt,
        message:
          'VERIFICATION TEMPORARILY UNAVAILABLE — Unable to reach the authoritative certificate database. Please retry shortly.',
      } satisfies PublicVerificationResult);
      return;
    }

    if (!cert || cert.certificateNumber.trim().toUpperCase() !== certNumber) {
      res.status(404).json({
        found: false,
        verified: false,
        unavailable: false,
        integrityMatch: false,
        tokenMatch: null,
        certificateNumber: certNumber,
        checkedAt,
        message: 'NOT FOUND — No certificate record matches this certificate number in the registry.',
      } satisfies PublicVerificationResult);
      return;
    }

    const hashCheck = verifyCertificateCanonicalHash(cert);
    const recomputedHash = hashCheck.recomputedHash;
    const integrityMatch = hashCheck.valid;
    const tokenMatch = qrToken ? timingSafeStringEqual(qrToken, cert.qrToken) : null;
    const verificationMode: 'qr_token' | 'manual_lookup' = qrToken ? 'qr_token' : 'manual_lookup';
    const isVerified =
      integrityMatch && cert.status === 'ACTIVE' && (tokenMatch === null || tokenMatch);

    const brand = resolveCertificateBrand(cert);
    const brandDisplayName = brand === 'scrap_route' ? 'SCRAP ROOT' : 'Parivahan Scrappers';

    const result: PublicVerificationResult = {
      found: true,
      verified: isVerified,
      unavailable: false,
      integrityMatch,
      tokenMatch,
      verificationMode,
      hashVersion: hashCheck.hashVersion,
      status: cert.status,
      brand,
      brandDisplayName,
      certificateNumber: cert.certificateNumber,
      scrappingRegNumber: cert.scrappingRegNumber,
      ownerName: cert.ownerName,
      vehicleRegNumber: cert.vehicleRegNumber,
      make: cert.make,
      model: cert.model,
      manufactureYear: cert.manufactureYear,
      issueDate: cert.issueDate,
      handoverDate: cert.handoverDate,
      maskedChassisNumber: maskSensitiveNumber(cert.chassisNumber),
      maskedEngineNumber: maskSensitiveNumber(cert.engineNumber),
      facilityName: cert.facilityName,
      facilityRvsfCode: cert.facilityRvsfCode,
      canonicalHash: cert.canonicalHash,
      recomputedHash,
      version: cert.version,
      originalIssuedAt: cert.originalRecord?.issuedAt ?? cert.createdAt,
      lastModifiedAt: cert.updatedAt,
      versionHistoryCount: (cert.versionHistory ?? []).length,
      archivedAt: cert.deletedAt,
      cancelledAt: cert.cancelledAt,
      checkedAt,
      message: !integrityMatch
        ? 'Integrity Alert: Canonical SHA-256 hash mismatch.'
        : tokenMatch === false
          ? 'QR Token Mismatch: This QR code token does not match the current official version.'
          : cert.status === 'CANCELLED'
            ? 'This certificate has been officially CANCELLED by the issuing authority.'
            : cert.status === 'SOFT_DELETED'
              ? 'This certificate record is ARCHIVED in the permanent registry and is no longer active.'
              : tokenMatch === true
                ? 'Authentic Certificate Verified via QR Token — Canonical SHA-256 Digest Matches Authoritative Registry.'
                : 'Certificate Record Matched by Number (Manual Lookup — Scan QR Code for Token Verification).',
    };

    res.json(result);
  });

  // ==========================================================================
  // MAKER & MAIN ADMIN CERTIFICATE ISSUANCE ROUTES
  // ==========================================================================
  const handleNextAvailableNumbers = async (req: AuthedRequest, res: Response) => {
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
    res.setHeader('Pragma', 'no-cache');
    const issueDate = sanitizeText(req.query.issueDate, 20);
    const excludeCert = sanitizeText(req.query.excludeCert, 40);
    const excludeReg = sanitizeText(req.query.excludeReg, 40);
    const parsedBrand = parseBrandParam(req.query.brand);
    if (!parsedBrand) {
      res.status(400).json({ error: 'Invalid certificate brand requested.' });
      return;
    }
    if (parsedBrand === 'scrap_route' && !isScrapRouteAuthorized(req, req.session!)) {
      res.status(403).json({
        error: 'Scrap Root PIN verification is required before generating Scrap Root numbers.',
        code: 'SCRAP_ROUTE_PIN_REQUIRED',
      });
      return;
    }
    const ownerKey = req.session!.sid || req.session!.username;
    const ip = getClientIp(req);
    try {
      const candidate = await numberReservationLedger.reserveFreshPair(getStore(), {
        issueDate: issueDate || undefined,
        brand: parsedBrand,
        ownerKey,
        excludeCert: excludeCert || undefined,
        excludeReg: excludeReg || undefined,
      });
      res.json(candidate);
    } catch (err) {
      const detail = err instanceof Error ? err.message : 'next_number_generation_failed';
      if (
        detail.toLowerCase().includes('supabase') ||
        detail.toLowerCase().includes('database') ||
        detail.toLowerCase().includes('fetch')
      ) {
        logSystemDiagnostic({
          code: 'DATABASE_READ_FAILURE',
          route: req.originalUrl,
          ip,
          role: req.session?.role,
          detail,
        });
      }
      logSystemDiagnostic({
        code: 'NEXT_NUMBER_API_FAILURE',
        route: req.originalUrl,
        ip,
        role: req.session?.role,
        detail,
      });
      res.status(503).json({
        error: 'Unable to generate unique certificate numbers from the registry. Please retry.',
        code: 'NEXT_NUMBER_API_FAILURE',
      });
    }
  };

  router.get('/certificates/next-numbers', requireAuth, handleNextAvailableNumbers);
  router.get('/certificates/candidate-numbers', requireAuth, handleNextAvailableNumbers);

  // Helper: Check both permanent vehicle_registration_registry and historical certificates
  async function findDuplicateVehicleRegistration(
    store: RegistryStore,
    rawRegNumber: string
  ): Promise<DuplicateRegistrationMatch | null> {
    const normalized = normalizeVehicleRegNumber(rawRegNumber);
    if (!normalized) return null;

    const regEntry = await store.getVehicleRegistrationRecord(normalized);
    if (regEntry) {
      const existingCert = await store.getCertificateById(regEntry.certificateId).catch(() => null);
      return {
        normalizedRegNumber: normalized,
        displayRegNumber: regEntry.displayRegNumber,
        existingCertificateId: regEntry.certificateId,
        existingCertificateNumber: regEntry.certificateNumber,
        existingBrand: existingCert ? resolveCertificateBrand(existingCert) : regEntry.brand,
        existingOwnerName: existingCert?.ownerName ?? regEntry.ownerName,
        existingVehicleSummary: existingCert
          ? `${existingCert.make} ${existingCert.model} (${existingCert.manufactureYear})`
          : regEntry.displayRegNumber,
        existingIssueDate: existingCert?.issueDate ?? regEntry.issueDate,
        existingStatus: existingCert?.status ?? 'ACTIVE',
        source: 'vehicle_registration_registry',
      };
    }

    const historicalMatches = await store.findCertificatesByNormalizedVehicleReg(normalized);
    if (historicalMatches.length > 0) {
      const first = historicalMatches[0];
      return {
        normalizedRegNumber: normalized,
        displayRegNumber: first.vehicleRegNumber,
        existingCertificateId: first.id,
        existingCertificateNumber: first.certificateNumber,
        existingBrand: resolveCertificateBrand(first),
        existingOwnerName: first.ownerName,
        existingVehicleSummary: `${first.make} ${first.model} (${first.manufactureYear})`,
        existingIssueDate: first.issueDate,
        existingStatus: first.status,
        source: 'historical_certificates',
      };
    }

    return null;
  }

  // Authenticated read-only duplicate vehicle registration lookup (pre-issuance review)
  router.get('/certificates/check-registration', requireAuth, async (req: AuthedRequest, res) => {
    const store = getStore();
    const rawReg = sanitizeText(req.query.vehicleRegNumber, 40);
    const normalized = normalizeVehicleRegNumber(rawReg);
    if (!normalized) {
      res.json({ duplicate: false, normalizedRegNumber: '', match: null });
      return;
    }
    try {
      const match = await findDuplicateVehicleRegistration(store, rawReg);
      res.json({
        duplicate: Boolean(match),
        normalizedRegNumber: normalized,
        match,
      });
    } catch (err) {
      logSystemDiagnostic({
        code: 'DATABASE_READ_FAILURE',
        route: req.originalUrl,
        ip: getClientIp(req),
        role: req.session?.role,
        detail: err instanceof Error ? err.message : 'check_registration_failed',
      });
      res.status(503).json({
        error: 'Unable to check vehicle registration registry right now. Please retry.',
        code: 'DATABASE_READ_FAILURE',
      });
    }
  });

  // Authenticated secret-free diagnostic endpoint for client-side PDF generation failures
  router.post('/diagnostics/pdf-failure', requireAuth, (req: AuthedRequest, res: Response) => {
    const body = (req.body ?? {}) as Record<string, unknown>;
    const certId = sanitizeText(body.certificateId, 80);
    const reason = sanitizeText(body.reason, 180) || 'client_pdf_generation_error';
    logSystemDiagnostic({
      code: 'PDF_GENERATION_FAILURE',
      route: req.originalUrl,
      ip: getClientIp(req),
      role: req.session?.role,
      detail: `certId=${certId || 'unknown'}:${reason}`,
    });
    res.json({ logged: true });
  });

  // Maker Latest Five Only (Server-Side Hard Limit = 5)
  router.get('/certificates/recent', requireAuth, async (_req, res) => {
    const store = getStore();
    const recent = await store.getRecentActiveCertificates(5);
    res.json({
      certificates: recent,
      maxAllowed: 5,
    });
  });

  // Get single certificate — Maker strictly restricted to the latest 5 recent certificates!
  router.get('/certificates/:id', requireAuth, async (req: AuthedRequest, res) => {
    const store = getStore();
    const id = sanitizeText(req.params.id, 100);
    const cert = await store.getCertificateById(id);
    if (!cert) {
      res.status(404).json({ error: 'Certificate not found.' });
      return;
    }

    if (req.session!.role === 'maker') {
      const recentFive = await store.getRecentActiveCertificates(5);
      const isAllowed = recentFive.some((c) => c.id === cert.id);
      if (!isAllowed) {
        res.status(403).json({
          error: 'Forbidden: Certificate Maker access is restricted to the latest five certificates only.',
        });
        return;
      }
    }

    res.json({ certificate: cert });
  });

  // Authenticated Maker Edit (within Maker's permitted latest-5 scope; preserves certificate number, updates SHA-256 & audit history)
  router.put('/certificates/:id', requireAuth, async (req: AuthedRequest, res) => {
    const store = getStore();
    const id = sanitizeText(req.params.id, 100);
    const existing = await store.getCertificateById(id);
    if (!existing) {
      res.status(404).json({ error: 'Certificate not found.' });
      return;
    }

    if (req.session!.role === 'maker') {
      if (existing.status !== 'ACTIVE') {
        res.status(400).json({ error: 'Only active certificates can be edited by a Certificate Maker.' });
        return;
      }
      const recentFive = await store.getRecentActiveCertificates(5);
      const isAllowed = recentFive.some((c) => c.id === existing.id);
      if (!isAllowed) {
        res.status(403).json({
          error: 'Forbidden: Certificate Maker editing is restricted to the latest five active certificates.',
        });
        return;
      }
    }

    const body = (req.body ?? {}) as Record<string, unknown>;
    const rawUpdates = body.updates && typeof body.updates === 'object' ? (body.updates as Record<string, unknown>) : body;
    const reason = sanitizeText(body.reason, 300) || `Updated by ${req.session!.role === 'main_admin' ? 'Main Core Admin' : 'Certificate Maker'}`;

    const existingBrand = resolveCertificateBrand(existing);
    if (
      rawUpdates.brand !== undefined &&
      rawUpdates.brand !== null &&
      rawUpdates.brand !== '' &&
      rawUpdates.brand !== existingBrand
    ) {
      res.status(403).json({ error: 'Certificate brand identity is permanent and cannot be changed.' });
      return;
    }

    const validated = validateCertificatePayload(
      {
        ...existing,
        ...rawUpdates,
        // Always preserve immutable identifiers, brand, and existing rtoAuthority
        brand: existingBrand,
        certificateNumber: existing.certificateNumber,
        scrappingRegNumber: existing.scrappingRegNumber,
        rtoAuthority: existing.rtoAuthority ?? '',
      },
      existingBrand
    );
    if (!validated.ok) {
      res.status(400).json({ error: validated.error });
      return;
    }

    const now = new Date().toISOString();
    const previousFields = extractCertificateCoreFields(existing);
    const preservedOriginal: OriginalCertificateSnapshot = existing.originalRecord ?? {
      version: 1,
      issuedAt: existing.createdAt,
      issuedBy: existing.createdBy,
      issuedByRole: existing.createdByRole,
      brand: existingBrand,
      certificateNumber: existing.certificateNumber,
      scrappingRegNumber: existing.scrappingRegNumber,
      canonicalHash:
        existing.versionHistory && existing.versionHistory.length > 0
          ? existing.versionHistory[existing.versionHistory.length - 1].previousCanonicalHash
          : existing.canonicalHash,
      qrToken: existing.qrToken,
      data:
        existing.versionHistory && existing.versionHistory.length > 0
          ? existing.versionHistory[existing.versionHistory.length - 1].previousData
          : previousFields,
    };

    const updates = validated.data;
    const nextVersion = existing.version + 1;
    const nextPdfStoragePath = buildImmutablePdfStoragePath(
      existing.id,
      nextVersion,
      existing.certificateNumber
    );
    const nextCertBase: Omit<CertificateRecord, 'canonicalHash'> = {
      ...existing,
      brand: existingBrand,
      issueDate: updates.issueDate,
      handoverDate: updates.handoverDate,
      ownerName: updates.ownerName,
      ownerAddress: updates.ownerAddress ?? '',
      idProofType: updates.idProofType ?? '',
      idProofNumber: updates.idProofNumber ?? '',
      vehicleRegNumber: updates.vehicleRegNumber,
      normalizedVehicleRegNumber: normalizeVehicleRegNumber(updates.vehicleRegNumber),
      make: updates.make,
      model: updates.model,
      manufactureYear: updates.manufactureYear,
      ...(updates.vehicleType !== undefined ? { vehicleType: updates.vehicleType } : {}),
      ...(updates.vehicleCondition !== undefined ? { vehicleCondition: updates.vehicleCondition } : {}),
      ...(updates.city !== undefined ? { city: updates.city } : {}),
      chassisNumber: updates.chassisNumber,
      engineNumber: updates.engineNumber,
      unhideChassisEngine: updates.unhideChassisEngine === true,
      rtoAuthority: existing.rtoAuthority ?? '',
      remarks: updates.remarks ?? '',
      version: nextVersion,
      qrToken: generateQrToken(),
      hashVersion: 2,
      pdfStoragePath: nextPdfStoragePath,
      updatedAt: now,
      originalRecord: preservedOriginal,
      versionHistory: existing.versionHistory ?? [],
    };

    const nextCanonicalHash = computeCanonicalHashV2(nextCertBase);
    const nextFields = extractCertificateCoreFields({
      ...nextCertBase,
      canonicalHash: nextCanonicalHash,
    });
    const fieldDiffs = computeCertificateFieldDiffs(previousFields, nextFields);
    const changedFields = fieldDiffs.map((d) => d.field);

    const existingPdfVersions: CertificatePdfVersionRef[] =
      existing.pdfVersions && existing.pdfVersions.length > 0
        ? existing.pdfVersions
        : [
            {
              version: existing.version,
              storagePath:
                existing.pdfStoragePath ??
                buildImmutablePdfStoragePath(
                  existing.id,
                  existing.version,
                  existing.certificateNumber
                ),
              generatedAt: existing.updatedAt,
              canonicalHash: existing.canonicalHash,
              ...(existing.driveFileId ? { driveFileId: existing.driveFileId } : {}),
            },
          ];

    const nextPdfVersions: CertificatePdfVersionRef[] = [
      ...existingPdfVersions,
      {
        version: nextVersion,
        storagePath: nextPdfStoragePath,
        generatedAt: now,
        canonicalHash: nextCanonicalHash,
      },
    ];

    const snapshot = {
      version: existing.version,
      editedAt: now,
      editedBy: req.session!.username,
      actorRole: req.session!.role,
      reason,
      changedFields,
      fieldDiffs,
      previousCanonicalHash: existing.canonicalHash,
      newCanonicalHash: nextCanonicalHash,
      previousData: previousFields,
    };

    const updated: CertificateRecord = {
      ...nextCertBase,
      pdfVersions: nextPdfVersions,
      versionHistory: [snapshot, ...(existing.versionHistory ?? [])],
      canonicalHash: nextCanonicalHash,
    };

    await store.saveCertificate(updated);
    const readBack = await store.getCertificateById(updated.id);
    if (
      !readBack ||
      readBack.id !== updated.id ||
      readBack.certificateNumber !== updated.certificateNumber ||
      readBack.scrappingRegNumber !== updated.scrappingRegNumber ||
      readBack.version !== updated.version ||
      readBack.ownerName !== updated.ownerName ||
      readBack.vehicleRegNumber !== updated.vehicleRegNumber ||
      readBack.canonicalHash !== updated.canonicalHash
    ) {
      res.status(503).json({
        error: 'Post-write verification failed while saving certificate edits. Please retry.',
        code: 'CERTIFICATE_SAVE_FAILURE',
      });
      return;
    }
    const versionDoc: CertificateVersionDocument = {
      id: `${updated.id}_v${updated.version}_${generateRecordId('ver')}`,
      certificateId: updated.id,
      certificateNumber: updated.certificateNumber,
      brand: existingBrand,
      version: updated.version,
      recordedAt: now,
      actor: req.session!.username,
      actorRole: req.session!.role,
      event: 'MODIFIED',
      reason,
      changedFields,
      fieldDiffs,
      previousCanonicalHash: existing.canonicalHash,
      canonicalHash: nextCanonicalHash,
      pdfStoragePath: nextPdfStoragePath,
      data: nextFields,
    };
    try {
      await store.appendCertificateVersion(versionDoc);
    } catch {
      // Embedded versionHistory on certificate remains complete even if secondary collection write retries
    }
    await store.addAuditLog({
      id: generateRecordId('aud'),
      timestamp: now,
      actor: req.session!.username,
      actorRole: req.session!.role,
      action: 'CERTIFICATE_EDITED',
      certificateId: updated.id,
      certificateNumber: updated.certificateNumber,
      reason,
      ipAddress: getClientIp(req),
      fieldDiffs,
      metadata: {
        brand: existingBrand,
        previousVersion: existing.version,
        newVersion: updated.version,
        changedFieldsCount: changedFields.length,
        changedFields: changedFields.join(', '),
        pdfStoragePath: nextPdfStoragePath,
      },
    });

    res.json({ certificate: updated });
  });

  // Authenticated Maker Archive (STRICTLY reversible soft-archive only; permanent deletion is forbidden for Maker)
  router.delete('/certificates/:id', requireAuth, async (req: AuthedRequest, res) => {
    const store = getStore();
    const id = sanitizeText(req.params.id, 100);
    const body = (req.body ?? {}) as Record<string, unknown>;

    if (body.permanent === true) {
      res.status(403).json({
        error:
          'Forbidden: Permanent deletion is strictly restricted to Main Core Admin owner authorization. Use Archive instead.',
      });
      return;
    }

    const existing = await store.getCertificateById(id);
    if (!existing) {
      res.status(404).json({ error: 'Certificate not found.' });
      return;
    }
    if (existing.status === 'SOFT_DELETED') {
      res.status(400).json({ error: 'Certificate has already been archived.' });
      return;
    }

    if (req.session!.role === 'maker') {
      const recentFive = await store.getRecentActiveCertificates(5);
      const isAllowed = recentFive.some((c) => c.id === existing.id);
      if (!isAllowed) {
        res.status(403).json({
          error: 'Forbidden: Certificate Maker archiving is restricted to the latest five active certificates.',
        });
        return;
      }
    }

    const reason =
      sanitizeText(body.reason, 300) ||
      `Archived by authenticated ${req.session!.role === 'main_admin' ? 'Main Core Admin' : 'Certificate Maker'}`;

    const now = new Date().toISOString();
    const existingBrand = resolveCertificateBrand(existing);
    const softDeletedBase: Omit<CertificateRecord, 'canonicalHash'> = {
      ...existing,
      status: 'SOFT_DELETED',
      hashVersion: 2,
      deletedAt: now,
      deletedBy: req.session!.username,
      deleteReason: reason,
      updatedAt: now,
    };
    const updated: CertificateRecord = {
      ...softDeletedBase,
      canonicalHash: computeCanonicalHashV2(softDeletedBase),
    };

    await store.saveCertificate(updated);
    const archivedReadBack = await store.getCertificateById(updated.id);
    if (!archivedReadBack || archivedReadBack.status !== 'SOFT_DELETED' || archivedReadBack.canonicalHash !== updated.canonicalHash) {
      res.status(503).json({ error: 'Post-write verification failed while archiving certificate. Please retry.' });
      return;
    }
    try {
      await store.appendCertificateVersion({
        id: `${updated.id}_archive_${generateRecordId('ver')}`,
        certificateId: updated.id,
        certificateNumber: updated.certificateNumber,
        brand: existingBrand,
        version: updated.version,
        recordedAt: now,
        actor: req.session!.username,
        actorRole: req.session!.role,
        event: 'ARCHIVED',
        reason,
        changedFields: ['status'],
        previousCanonicalHash: existing.canonicalHash,
        canonicalHash: updated.canonicalHash,
        data: extractCertificateCoreFields(updated),
      });
    } catch {
      // non-fatal
    }
    await store.addAuditLog({
      id: generateRecordId('aud'),
      timestamp: now,
      actor: req.session!.username,
      actorRole: req.session!.role,
      action: 'CERTIFICATE_SOFT_DELETED',
      certificateId: updated.id,
      certificateNumber: updated.certificateNumber,
      reason,
      ipAddress: getClientIp(req),
      metadata: {
        brand: existingBrand,
        archived: true,
        permanent: false,
        reservedNumbersRetained: true,
      },
    });

    res.json({
      success: true,
      archived: true,
      permanent: false,
      deletedId: updated.id,
      certificateNumber: updated.certificateNumber,
      deletedAt: now,
      deletedBy: req.session!.username,
    });
  });

  // Atomic Certificate Creation with Idempotency Key & Collision Protection
  router.post('/certificates', requireAuth, async (req: AuthedRequest, res) => {
    const startMs = Date.now();
    const store = getStore();
    const ip = getClientIp(req);

    const requestedBrand = parseBrandParam((req.body as Record<string, unknown>)?.brand);
    if (!requestedBrand) {
      res.status(400).json({ error: 'Invalid certificate brand specified.' });
      return;
    }

    if (requestedBrand === 'scrap_route' && !isScrapRouteAuthorized(req, req.session!)) {
      res.status(403).json({
        error: 'Scrap Root PIN verification is required to issue Scrap Root certificates.',
        code: 'SCRAP_ROUTE_PIN_REQUIRED',
      });
      return;
    }

    const validated = validateCertificatePayload(req.body, requestedBrand);
    if (!validated.ok) {
      res.status(400).json({ error: validated.error });
      return;
    }

    const headerKey = sanitizeText(req.headers['idempotency-key'], 128);
    const bodyKey = sanitizeText((req.body as Record<string, unknown>)?.idempotencyKey, 128);
    const idempotencyKey = headerKey || bodyKey || generateRecordId('idemp');
    const requestFingerprint = computeSha256(
      JSON.stringify({
        brand: requestedBrand,
        issueDate: validated.data.issueDate.trim(),
        handoverDate: validated.data.handoverDate.trim(),
        ownerName: validated.data.ownerName.trim().toUpperCase(),
        vehicleRegNumber: normalizeVehicleRegNumber(validated.data.vehicleRegNumber),
        make: validated.data.make.trim().toUpperCase(),
        model: validated.data.model.trim().toUpperCase(),
        manufactureYear: Number(validated.data.manufactureYear),
        vehicleType: (validated.data.vehicleType ?? '').trim().toUpperCase(),
        vehicleCondition: (validated.data.vehicleCondition ?? '').trim().toUpperCase(),
        city: (validated.data.city ?? '').trim().toUpperCase(),
        chassisNumber: validated.data.chassisNumber.trim().toUpperCase(),
        engineNumber: validated.data.engineNumber.trim().toUpperCase(),
      })
    );

    // Fast path: return existing certificate if this exact submission was already committed
    let settings: SystemSettings;
    try {
      const existingIdemp = await store.getIdempotencyRecord(idempotencyKey);
      if (existingIdemp) {
        if (
          existingIdemp.requestFingerprint &&
          !timingSafeStringEqual(existingIdemp.requestFingerprint, requestFingerprint)
        ) {
          res.status(409).json({
            error:
              'This submission key was already used for a different certificate payload. Refresh the form and submit again.',
            code: 'IDEMPOTENCY_PAYLOAD_MISMATCH',
          });
          return;
        }
        const existingCert = await store.getCertificateById(existingIdemp.certificateId);
        if (
          existingCert &&
          existingCert.certificateNumber.toUpperCase() ===
            existingIdemp.certificateNumber.toUpperCase()
        ) {
          res.status(200).json({
            certificate: existingCert,
            idempotentReplay: true,
            persistenceMs: Date.now() - startMs,
          });
          return;
        }
      }
      settings = await store.getSettings();
    } catch (err) {
      logSystemDiagnostic({
        code: 'DATABASE_READ_FAILURE',
        route: req.originalUrl,
        ip,
        role: req.session?.role,
        detail: err instanceof Error ? err.message : 'Unable to read idempotency/settings',
      });
      res.status(503).json({
        error: 'Unable to communicate with the certificate database. Please retry.',
        code: 'DATABASE_READ_FAILURE',
      });
      return;
    }

    const input = validated.data;
    const now = new Date().toISOString();
    const driveReady = settings.driveSyncEnabled && isDriveConfigured(settings.driveFolderId);
    const normalizedVehReg = normalizeVehicleRegNumber(input.vehicleRegNumber);

    // Permanent Vehicle Registration Number Duplicate Detection BEFORE issuance
    // Checks BOTH permanent vehicle_registration_registry AND historical certificates.
    let duplicateMatch: DuplicateRegistrationMatch | null = null;
    try {
      if (normalizedVehReg) {
        duplicateMatch = await findDuplicateVehicleRegistration(store, input.vehicleRegNumber);
      }
    } catch (err) {
      logSystemDiagnostic({
        code: 'DATABASE_READ_FAILURE',
        route: req.originalUrl,
        ip,
        role: req.session?.role,
        detail: err instanceof Error ? err.message : 'Unable to check vehicle registration registry',
      });
      res.status(503).json({
        error: 'Unable to verify vehicle registration uniqueness against the database. Please retry.',
        code: 'DATABASE_READ_FAILURE',
      });
      return;
    }

    const rawOverride = (req.body as Record<string, unknown>)?.duplicateOverride as
      | {
          ownerPassword?: unknown;
          reason?: unknown;
          acknowledgedCertificateNumber?: unknown;
        }
      | undefined;

    let approvedOverrideMeta:
      | {
          existingMatch: DuplicateRegistrationMatch;
          approvedBy: string;
          reason: string;
          approvedAt: string;
        }
      | undefined;

    if (duplicateMatch) {
      if (!rawOverride || typeof rawOverride !== 'object') {
        try {
          await store.addAuditLog({
            id: generateRecordId('aud'),
            timestamp: now,
            actor: req.session!.username,
            actorRole: req.session!.role,
            action: 'DUPLICATE_REG_BLOCKED',
            certificateId: duplicateMatch.existingCertificateId,
            certificateNumber: duplicateMatch.existingCertificateNumber,
            reason: `Automatic issuance stopped: vehicle registration ${input.vehicleRegNumber} already exists on ${duplicateMatch.existingCertificateNumber}`,
            ipAddress: ip,
            metadata: {
              requestedBrand,
              normalizedVehicleRegNumber: normalizedVehReg,
              existingCertificateNumber: duplicateMatch.existingCertificateNumber,
            },
          });
        } catch {
          // non-fatal
        }
        res.status(409).json({
          error: `Vehicle registration number ${input.vehicleRegNumber} already has an issued certificate (${duplicateMatch.existingCertificateNumber}). Automatic issuance has been stopped for owner review.`,
          code: 'DUPLICATE_VEHICLE_REGISTRATION',
          existingCertificate: duplicateMatch,
        });
        return;
      }

      // Separate Owner-Authorized Exception Workflow
      const overridePassword =
        typeof rawOverride.ownerPassword === 'string' ? rawOverride.ownerPassword : '';
      const overrideReason = sanitizeText(rawOverride.reason, 400);
      const acknowledgedCertNo = sanitizeText(
        rawOverride.acknowledgedCertificateNumber,
        40
      ).toUpperCase();

      if (!overrideReason || overrideReason.length < 8) {
        res.status(400).json({
          error:
            'Owner-authorized duplicate registration exception requires a written reason (at least 8 characters).',
          code: 'DUPLICATE_OVERRIDE_REASON_REQUIRED',
          existingCertificate: duplicateMatch,
        });
        return;
      }

      if (
        !acknowledgedCertNo ||
        acknowledgedCertNo !== duplicateMatch.existingCertificateNumber.toUpperCase()
      ) {
        res.status(400).json({
          error: `Owner-authorized exception requires confirming the existing certificate number (${duplicateMatch.existingCertificateNumber}).`,
          code: 'DUPLICATE_OVERRIDE_ACK_REQUIRED',
          existingCertificate: duplicateMatch,
        });
        return;
      }

      const credRes = await resolveAuthoritativeCredentials(store);
      if (
        !credRes.ok ||
        !credRes.creds ||
        !overridePassword ||
        !verifyPassword(overridePassword, credRes.creds.mainAdminPasswordHash)
      ) {
        res.status(403).json({
          error:
            'Invalid Main Core Admin owner password. Duplicate registration exception requires owner authorization.',
          code: 'DUPLICATE_OVERRIDE_AUTH_FAILED',
          existingCertificate: duplicateMatch,
        });
        return;
      }

      approvedOverrideMeta = {
        existingMatch: duplicateMatch,
        approvedBy: `main_admin (via ${req.session!.username})`,
        reason: overrideReason,
        approvedAt: now,
      };
    }

    // Enforce session ownership so one user/tab cannot steal another active reservation
    const reservationOwnerKey = req.session!.sid || req.session!.username;
    let candidateCertNo = input.certificateNumber;
    let candidateRegNo = input.scrappingRegNumber;
    if (candidateCertNo || candidateRegNo) {
      const ownership = numberReservationLedger.checkOwnershipForCommit(
        candidateCertNo || '',
        candidateRegNo || '',
        reservationOwnerKey
      );
      if (!ownership.ok) {
        res.status(409).json({
          error:
            'This certificate or registration number is currently reserved by another active session. Please click Refresh to generate a fresh unique number.',
          code: 'NUMBER_RESERVATION_CONFLICT',
        });
        return;
      }
    }

    // Retry up to 8 times with fresh CSPRNG unique pairs if a candidate collides concurrently
    let excludePrevCert: string | undefined;
    let excludePrevReg: string | undefined;
    for (let attempt = 0; attempt < 8; attempt++) {
      if (!candidateCertNo || !candidateRegNo || attempt > 0) {
        try {
          const fresh = await numberReservationLedger.reserveFreshPair(store, {
            issueDate: input.issueDate,
            brand: requestedBrand,
            ownerKey: reservationOwnerKey,
            excludeCert: excludePrevCert,
            excludeReg: excludePrevReg,
          });
          candidateCertNo = fresh.certificateNumber;
          candidateRegNo = fresh.scrappingRegNumber;
        } catch (err) {
          logSystemDiagnostic({
            code: 'CERTIFICATE_RESERVATION_FAILURE',
            route: req.originalUrl,
            ip,
            role: req.session?.role,
            detail: err instanceof Error ? err.message : 'Unique CSPRNG number reservation failed',
          });
          try {
            await store.addAuditLog({
              id: generateRecordId('aud'),
              timestamp: new Date().toISOString(),
              actor: req.session!.username,
              actorRole: req.session!.role,
              action: 'CERTIFICATE_ISSUANCE_FAILED',
              ipAddress: ip,
              reason: 'Number reservation failed before issuance; no fallback number invented',
              metadata: { brand: requestedBrand, stage: 'number_reservation' },
            });
          } catch {
            // non-fatal
          }
          res.status(503).json({
            error: 'Unable to reserve a unique certificate number. Issuance stopped safely — please retry.',
            code: 'CERTIFICATE_RESERVATION_FAILURE',
          });
          return;
        }
      }

      // Pre-save consistency validation: brand strictly matches allocated certificate & scrapping prefixes
      if (
        !isValidCertificateNumberFormat(candidateCertNo, requestedBrand) ||
        !isValidScrappingRegFormat(candidateRegNo, requestedBrand)
      ) {
        candidateCertNo = undefined;
        candidateRegNo = undefined;
        continue;
      }

      const certId = generateCertificateUuid();
      const qrToken = generateQrToken();
      const pdfStoragePath = buildImmutablePdfStoragePath(certId, 1, candidateCertNo);
      const baseCert: Omit<CertificateRecord, 'canonicalHash'> = {
        id: certId,
        brand: requestedBrand,
        certificateNumber: candidateCertNo,
        scrappingRegNumber: candidateRegNo,
        status: 'ACTIVE',
        version: 1,
        issueDate: input.issueDate,
        handoverDate: input.handoverDate,
        ownerName: input.ownerName,
        ownerAddress: input.ownerAddress ?? '',
        idProofType: input.idProofType ?? '',
        idProofNumber: input.idProofNumber ?? '',
        vehicleRegNumber: input.vehicleRegNumber,
        normalizedVehicleRegNumber: normalizedVehReg,
        make: input.make,
        model: input.model,
        manufactureYear: input.manufactureYear,
        ...(input.vehicleType ? { vehicleType: input.vehicleType } : {}),
        ...(input.vehicleCondition ? { vehicleCondition: input.vehicleCondition } : {}),
        ...(input.city ? { city: input.city } : {}),
        chassisNumber: input.chassisNumber,
        engineNumber: input.engineNumber,
        unhideChassisEngine: input.unhideChassisEngine === true,
        rtoAuthority: input.rtoAuthority ?? '',
        facilityName: requestedBrand === 'scrap_route' ? 'Scrap Root' : settings.facilityName,
        facilityRvsfCode: settings.facilityRvsfCode,
        facilityAddress: settings.facilityAddress,
        remarks: input.remarks ?? '',
        qrToken,
        hashVersion: 2,
        pdfStoragePath,
        ...(approvedOverrideMeta
          ? {
              duplicateOverrideOfCertificateId:
                approvedOverrideMeta.existingMatch.existingCertificateId,
              duplicateOverrideOfCertificateNumber:
                approvedOverrideMeta.existingMatch.existingCertificateNumber,
              duplicateOverrideReason: approvedOverrideMeta.reason,
              duplicateOverrideApprovedBy: approvedOverrideMeta.approvedBy,
              duplicateOverrideApprovedAt: approvedOverrideMeta.approvedAt,
            }
          : {}),
        createdAt: now,
        updatedAt: now,
        createdBy: req.session!.username,
        createdByRole: req.session!.role,
        versionHistory: [],
        driveSyncStatus: driveReady ? 'PENDING' : 'NOT_CONFIGURED',
      };

      const canonicalHash = computeCanonicalHashV2(baseCert);
      const initialFields = extractCertificateCoreFields({ ...baseCert, canonicalHash });
      const originalRecord: OriginalCertificateSnapshot = {
        version: 1,
        issuedAt: now,
        issuedBy: req.session!.username,
        issuedByRole: req.session!.role,
        brand: requestedBrand,
        certificateNumber: candidateCertNo,
        scrappingRegNumber: candidateRegNo,
        canonicalHash,
        qrToken,
        hashVersion: 2,
        data: initialFields,
      };

      const certificate: CertificateRecord = {
        ...baseCert,
        pdfVersions: [
          {
            version: 1,
            storagePath: pdfStoragePath,
            generatedAt: now,
            canonicalHash,
          },
        ],
        originalRecord,
        canonicalHash,
      };

      const initialVersionDoc: CertificateVersionDocument = {
        id: `${certificate.id}_v1`,
        certificateId: certificate.id,
        certificateNumber: certificate.certificateNumber,
        brand: requestedBrand,
        version: 1,
        recordedAt: now,
        actor: req.session!.username,
        actorRole: req.session!.role,
        event: 'ISSUED',
        reason: approvedOverrideMeta
          ? `Owner-authorized duplicate registration exception: ${approvedOverrideMeta.reason}`
          : 'Original certificate issuance',
        changedFields: [],
        canonicalHash,
        pdfStoragePath,
        data: initialFields,
      };

      try {
        const committed = await store.createCertificateAtomic({
          certificate,
          idempotencyKey,
          requestFingerprint,
          initialVersionDoc,
          ...(approvedOverrideMeta
            ? {
                vehicleRegistrationOverride: {
                  existingPrimary: {
                    certificateId: approvedOverrideMeta.existingMatch.existingCertificateId,
                    certificateNumber:
                      approvedOverrideMeta.existingMatch.existingCertificateNumber,
                    brand: approvedOverrideMeta.existingMatch.existingBrand,
                    ownerName: approvedOverrideMeta.existingMatch.existingOwnerName,
                    issueDate: approvedOverrideMeta.existingMatch.existingIssueDate,
                    displayRegNumber: approvedOverrideMeta.existingMatch.displayRegNumber,
                    registeredAt: approvedOverrideMeta.existingMatch.existingIssueDate,
                  },
                  approvedBy: approvedOverrideMeta.approvedBy,
                  reason: approvedOverrideMeta.reason,
                  approvedAt: approvedOverrideMeta.approvedAt,
                },
              }
            : {}),
          auditLog: {
            id: generateRecordId('aud'),
            timestamp: now,
            actor: req.session!.username,
            actorRole: req.session!.role,
            action: 'CERTIFICATE_CREATED',
            certificateId: certificate.id,
            certificateNumber: certificate.certificateNumber,
            ipAddress: ip,
            metadata: {
              brand: requestedBrand,
              scrappingRegNumber: certificate.scrappingRegNumber,
              vehicleRegNumber: certificate.vehicleRegNumber,
              pdfStoragePath,
              ...(approvedOverrideMeta
                ? {
                    duplicateOverride: true,
                    duplicateOverrideOf:
                      approvedOverrideMeta.existingMatch.existingCertificateNumber,
                  }
                : {}),
            },
          },
        });

        // Post-write durability read-back verification before confirming issuance to client
        const verifiedReadBack = await store.getCertificateById(committed.id);
        if (
          !verifiedReadBack ||
          verifiedReadBack.id !== committed.id ||
          verifiedReadBack.certificateNumber !== committed.certificateNumber ||
          verifiedReadBack.scrappingRegNumber !== committed.scrappingRegNumber ||
          resolveCertificateBrand(verifiedReadBack) !== requestedBrand ||
          verifiedReadBack.ownerName !== committed.ownerName ||
          (verifiedReadBack.ownerAddress ?? '') !== (committed.ownerAddress ?? '') ||
          (verifiedReadBack.idProofType ?? '') !== (committed.idProofType ?? '') ||
          (verifiedReadBack.idProofNumber ?? '') !== (committed.idProofNumber ?? '') ||
          verifiedReadBack.vehicleRegNumber !== committed.vehicleRegNumber ||
          verifiedReadBack.make !== committed.make ||
          verifiedReadBack.model !== committed.model ||
          Number(verifiedReadBack.manufactureYear) !== Number(committed.manufactureYear) ||
          verifiedReadBack.chassisNumber !== committed.chassisNumber ||
          verifiedReadBack.engineNumber !== committed.engineNumber ||
          verifiedReadBack.issueDate !== committed.issueDate ||
          verifiedReadBack.handoverDate !== committed.handoverDate ||
          verifiedReadBack.qrToken !== committed.qrToken ||
          verifiedReadBack.pdfStoragePath !== committed.pdfStoragePath ||
          verifiedReadBack.status !== committed.status ||
          verifiedReadBack.hashVersion !== committed.hashVersion ||
          verifiedReadBack.canonicalHash !== committed.canonicalHash
        ) {
          throw new Error('Post-write database read-back verification failed for newly issued certificate.');
        }

        if (normalizedVehReg) {
          const regVerify = await store.getVehicleRegistrationRecord(normalizedVehReg);
          const regLinked =
            regVerify &&
            (regVerify.certificateId === verifiedReadBack.id ||
              (regVerify.exceptionCertificateIds ?? []).includes(verifiedReadBack.id));
          if (!regLinked) {
            throw new Error(
              'Post-write verification failed: vehicle registration registry does not reference the saved certificate.'
            );
          }
        }

        if (approvedOverrideMeta) {
          try {
            await store.addAuditLog({
              id: generateRecordId('aud'),
              timestamp: now,
              actor: approvedOverrideMeta.approvedBy,
              actorRole: 'main_admin',
              action: 'DUPLICATE_REG_OVERRIDE_APPROVED',
              certificateId: verifiedReadBack.id,
              certificateNumber: verifiedReadBack.certificateNumber,
              reason: approvedOverrideMeta.reason,
              ipAddress: ip,
              metadata: {
                brand: requestedBrand,
                vehicleRegNumber: verifiedReadBack.vehicleRegNumber,
                normalizedVehicleRegNumber: normalizedVehReg,
                originalCertificateId: approvedOverrideMeta.existingMatch.existingCertificateId,
                originalCertificateNumber:
                  approvedOverrideMeta.existingMatch.existingCertificateNumber,
              },
            });
          } catch {
            // Primary audit log already persisted atomically
          }
        }

        // Release temporary hold now that PostgreSQL permanently owns the numbers
        numberReservationLedger.releaseAfterCommit(
          committed.certificateNumber,
          committed.scrappingRegNumber
        );

        // Fire-and-forget optional Google Drive sync (never blocks issuance response)
        if (driveReady) {
          void syncCertificateToDriveInBackground(store, verifiedReadBack, 1);
        }

        res.status(201).json({
          certificate: verifiedReadBack,
          idempotentReplay: false,
          verifiedReadBack: true,
          persistenceMs: Date.now() - startMs,
        });
        return;
      } catch (err) {
        if ((err as NodeJS.ErrnoException)?.code === 'IDEMPOTENCY_PAYLOAD_MISMATCH') {
          res.status(409).json({
            error:
              'This submission key was already used for a different certificate payload. Refresh the form and submit again.',
            code: 'IDEMPOTENCY_PAYLOAD_MISMATCH',
          });
          return;
        }
        if ((err as NodeJS.ErrnoException)?.code === 'DUPLICATE_VEHICLE_REGISTRATION') {
          const raceMatch = await findDuplicateVehicleRegistration(
            store,
            input.vehicleRegNumber
          ).catch(() => null);
          res.status(409).json({
            error: `Vehicle registration number ${input.vehicleRegNumber} was concurrently registered${raceMatch ? ` on certificate ${raceMatch.existingCertificateNumber}` : ''}. Automatic issuance has been stopped for owner review.`,
            code: 'DUPLICATE_VEHICLE_REGISTRATION',
            existingCertificate: raceMatch,
          });
          return;
        }
        if ((err as NodeJS.ErrnoException)?.code === 'NUMBER_COLLISION') {
          // Confirmed DB collision: release colliding hold and draw a brand-new CSPRNG pair
          numberReservationLedger.releaseAfterCommit(candidateCertNo, candidateRegNo);
          excludePrevCert = candidateCertNo;
          excludePrevReg = candidateRegNo;
          logSystemDiagnostic({
            code: 'CERTIFICATE_RESERVATION_FAILURE',
            route: req.originalUrl,
            ip,
            role: req.session?.role,
            detail: `number_collision_retry_attempt_${attempt + 1}`,
          });
          candidateCertNo = undefined;
          candidateRegNo = undefined;
          continue;
        }
        // Ambiguous failure or timeout: keep hold locked so pair is never reused prematurely
        numberReservationLedger.markCommitUncertain(
          candidateCertNo,
          candidateRegNo,
          reservationOwnerKey,
          requestedBrand
        );
        logSystemDiagnostic({
          code: 'CERTIFICATE_SAVE_FAILURE',
          route: req.originalUrl,
          ip,
          role: req.session?.role,
          detail: err instanceof Error ? err.message : 'Atomic PostgreSQL certificate save failed',
        });
        try {
          await store.addAuditLog({
            id: generateRecordId('aud'),
            timestamp: new Date().toISOString(),
            actor: req.session!.username,
            actorRole: req.session!.role,
            action: 'CERTIFICATE_ISSUANCE_FAILED',
            certificateNumber: candidateCertNo,
            ipAddress: ip,
            reason: 'Atomic PostgreSQL persistence or read-back verification failed',
            metadata: { brand: requestedBrand, stage: 'atomic_commit' },
          });
        } catch {
          // non-fatal
        }
        res.status(503).json({
          error: 'Failed to save certificate to Supabase PostgreSQL. Please retry — idempotency prevents duplicates.',
          code: 'CERTIFICATE_SAVE_FAILURE',
        });
        return;
      }
    }

    logSystemDiagnostic({
      code: 'CERTIFICATE_RESERVATION_FAILURE',
      route: req.originalUrl,
      ip,
      role: req.session?.role,
      detail: 'exhausted_8_collision_retries',
    });
    try {
      await store.addAuditLog({
        id: generateRecordId('aud'),
        timestamp: new Date().toISOString(),
        actor: req.session!.username,
        actorRole: req.session!.role,
        action: 'CERTIFICATE_ISSUANCE_FAILED',
        ipAddress: ip,
        reason: 'Exhausted 8 atomic number collision retries; no fallback number invented',
        metadata: { brand: requestedBrand, stage: 'collision_exhausted' },
      });
    } catch {
      // non-fatal
    }
    res.status(503).json({
      error: 'Unable to reserve unique certificate numbers due to high concurrency. Please try again.',
      code: 'CERTIFICATE_RESERVATION_FAILURE',
    });
  });

  // Explicitly deny Maker attempts to list all certificates on base route
  router.get('/certificates', requireMainAdmin, async (_req, res) => {
    const certificates = await getStore().getAllCertificates();
    res.json({ certificates, total: certificates.length });
  });

  // ==========================================================================
  // MAIN CORE ADMIN PROTECTED ROUTES
  // ==========================================================================
  async function buildDashboardStats(
    store: RegistryStore,
    certs: CertificateRecord[]
  ): Promise<DashboardStats> {
    const [reserved, backups, auditLogs] = await Promise.all([
      store.getReservedCounts(),
      store.listBackups(),
      store.getAuditLogs(500),
    ]);

    const todayPrefix = new Date().toISOString().slice(0, 10);
    const monthPrefix = new Date().toISOString().slice(0, 7);

    const parivahanCertificates = certs.filter(
      (c) => resolveCertificateBrand(c) === 'parivahan'
    ).length;
    const scrapRouteCertificates = certs.filter(
      (c) => resolveCertificateBrand(c) === 'scrap_route'
    ).length;
    const modifiedCertificates = certs.filter(
      (c) => c.version > 1 || (c.versionHistory && c.versionHistory.length > 0)
    ).length;
    const failedIssuanceAttempts = auditLogs.filter(
      (l) => l.action === 'CERTIFICATE_ISSUANCE_FAILED'
    ).length;

    return {
      totalCertificates: certs.length,
      parivahanCertificates,
      scrapRouteCertificates,
      activeCertificates: certs.filter((c) => c.status === 'ACTIVE').length,
      cancelledCertificates: certs.filter((c) => c.status === 'CANCELLED').length,
      softDeletedCertificates: certs.filter((c) => c.status === 'SOFT_DELETED').length,
      modifiedCertificates,
      failedIssuanceAttempts,
      issuedToday: certs.filter((c) => c.createdAt.startsWith(todayPrefix)).length,
      issuedThisMonth: certs.filter((c) => c.createdAt.startsWith(monthPrefix)).length,
      reservedCertNumbers: reserved.certCount,
      reservedRegNumbers: reserved.regCount,
      totalBackups: backups.length,
      lastBackupAt: backups.find((b) => b.verified)?.createdAt ?? backups[0]?.createdAt ?? null,
      driveSyncedCount: certs.filter((c) => c.driveSyncStatus === 'SYNCED').length,
      driveFailedCount: certs.filter((c) => c.driveSyncStatus === 'FAILED').length,
      storageMode: store.mode,
    };
  }

  router.get('/admin/stats', requireMainAdmin, async (_req, res) => {
    const store = getStore();
    const certs = await store.getAllCertificates();
    const stats = await buildDashboardStats(store, certs);
    res.json(stats);
  });

  router.get('/admin/certificates', requireMainAdmin, async (req, res) => {
    const store = getStore();
    const search = sanitizeText(req.query.search, 120).toLowerCase();
    const status = sanitizeText(req.query.status, 30).toUpperCase();
    const includeStats = String(req.query.includeStats || '').toLowerCase() === 'true';
    const rawLimit = req.query.limit !== undefined ? Number(req.query.limit) : null;
    const rawOffset = req.query.offset !== undefined ? Number(req.query.offset) : 0;

    const all = await store.getAllCertificates();
    const filtered = all.filter((c) => {
      if (status && status !== 'ALL' && c.status !== status) return false;
      if (!search) return true;
      return (
        c.certificateNumber.toLowerCase().includes(search) ||
        c.scrappingRegNumber.toLowerCase().includes(search) ||
        c.ownerName.toLowerCase().includes(search) ||
        c.vehicleRegNumber.toLowerCase().includes(search) ||
        c.chassisNumber.toLowerCase().includes(search) ||
        c.engineNumber.toLowerCase().includes(search) ||
        c.make.toLowerCase().includes(search) ||
        c.model.toLowerCase().includes(search)
      );
    });

    let pageItems = filtered;
    let offset = 0;
    let limit: number | null = null;
    if (rawLimit !== null && Number.isFinite(rawLimit) && rawLimit > 0) {
      limit = Math.min(Math.max(1, Math.floor(rawLimit)), 500);
      offset = Number.isFinite(rawOffset) && rawOffset >= 0 ? Math.floor(rawOffset) : 0;
      pageItems = filtered.slice(offset, offset + limit);
    }

    const stats = includeStats ? await buildDashboardStats(store, all) : undefined;
    res.json({
      certificates: pageItems,
      total: filtered.length,
      registryTotal: all.length,
      ...(limit !== null ? { limit, offset, hasMore: offset + pageItems.length < filtered.length } : {}),
      ...(stats ? { stats } : {}),
    });
  });

  // Protected Edit (preserves version history, recomputes SHA-256 & rotates QR token)
  router.put('/admin/certificates/:id', requireMainAdmin, async (req: AuthedRequest, res) => {
    const store = getStore();
    const id = sanitizeText(req.params.id, 100);
    const body = (req.body ?? {}) as Record<string, unknown>;
    const protectedPassword = typeof body.protectedPassword === 'string' ? body.protectedPassword : '';
    const reason = sanitizeText(body.reason, 300);

    if (!reason || reason.length < 5) {
      res.status(400).json({ error: 'A mandatory edit reason (at least 5 characters) is required.' });
      return;
    }

    const authorized = await verifyProtectedPassword(protectedPassword, 'edit');
    if (!authorized) {
      res.status(403).json({ error: 'Invalid protected-action authorization password.' });
      return;
    }

    const existing = await store.getCertificateById(id);
    if (!existing) {
      res.status(404).json({ error: 'Certificate not found.' });
      return;
    }

    const existingBrand = resolveCertificateBrand(existing);
    const adminRawUpdates =
      body.updates && typeof body.updates === 'object'
        ? (body.updates as Record<string, unknown>)
        : {};
    const requestedAdminBrand = adminRawUpdates.brand ?? body.brand;
    if (
      requestedAdminBrand !== undefined &&
      requestedAdminBrand !== null &&
      requestedAdminBrand !== '' &&
      requestedAdminBrand !== existingBrand
    ) {
      res.status(403).json({ error: 'Certificate brand identity is permanent and cannot be changed.' });
      return;
    }

    const validated = validateCertificatePayload(
      {
        ...existing,
        ...adminRawUpdates,
        brand: existingBrand,
        certificateNumber: existing.certificateNumber,
        scrappingRegNumber: existing.scrappingRegNumber,
      },
      existingBrand
    );
    if (!validated.ok) {
      res.status(400).json({ error: validated.error });
      return;
    }

    const now = new Date().toISOString();
    const previousFields = extractCertificateCoreFields(existing);
    const preservedOriginal: OriginalCertificateSnapshot = existing.originalRecord ?? {
      version: 1,
      issuedAt: existing.createdAt,
      issuedBy: existing.createdBy,
      issuedByRole: existing.createdByRole,
      brand: existingBrand,
      certificateNumber: existing.certificateNumber,
      scrappingRegNumber: existing.scrappingRegNumber,
      canonicalHash:
        existing.versionHistory && existing.versionHistory.length > 0
          ? existing.versionHistory[existing.versionHistory.length - 1].previousCanonicalHash
          : existing.canonicalHash,
      qrToken: existing.qrToken,
      data:
        existing.versionHistory && existing.versionHistory.length > 0
          ? existing.versionHistory[existing.versionHistory.length - 1].previousData
          : previousFields,
    };

    const updates = validated.data;
    const nextCertBase: Omit<CertificateRecord, 'canonicalHash'> = {
      ...existing,
      brand: existingBrand,
      issueDate: updates.issueDate,
      handoverDate: updates.handoverDate,
      ownerName: updates.ownerName,
      ownerAddress: updates.ownerAddress ?? '',
      idProofType: updates.idProofType ?? '',
      idProofNumber: updates.idProofNumber ?? '',
      vehicleRegNumber: updates.vehicleRegNumber,
      make: updates.make,
      model: updates.model,
      manufactureYear: updates.manufactureYear,
      chassisNumber: updates.chassisNumber,
      engineNumber: updates.engineNumber,
      unhideChassisEngine: updates.unhideChassisEngine === true,
      rtoAuthority: existing.rtoAuthority ?? '',
      remarks: updates.remarks ?? '',
      normalizedVehicleRegNumber: normalizeVehicleRegNumber(updates.vehicleRegNumber),
      version: existing.version + 1,
      qrToken: generateQrToken(),
      hashVersion: 2,
      pdfStoragePath: buildImmutablePdfStoragePath(
        existing.id,
        existing.version + 1,
        existing.certificateNumber
      ),
      updatedAt: now,
      originalRecord: preservedOriginal,
      versionHistory: existing.versionHistory ?? [],
    };

    const nextCanonicalHash = computeCanonicalHashV2(nextCertBase);
    const nextFields = extractCertificateCoreFields({
      ...nextCertBase,
      canonicalHash: nextCanonicalHash,
    });
    const fieldDiffs = computeCertificateFieldDiffs(previousFields, nextFields);
    const changedFields = fieldDiffs.map((d) => d.field);

    const existingPdfVersions: CertificatePdfVersionRef[] =
      existing.pdfVersions && existing.pdfVersions.length > 0
        ? existing.pdfVersions
        : [
            {
              version: existing.version,
              storagePath:
                existing.pdfStoragePath ??
                buildImmutablePdfStoragePath(
                  existing.id,
                  existing.version,
                  existing.certificateNumber
                ),
              generatedAt: existing.updatedAt,
              canonicalHash: existing.canonicalHash,
              ...(existing.driveFileId ? { driveFileId: existing.driveFileId } : {}),
            },
          ];

    const nextPdfVersions: CertificatePdfVersionRef[] = [
      ...existingPdfVersions,
      {
        version: nextCertBase.version,
        storagePath: nextCertBase.pdfStoragePath!,
        generatedAt: now,
        canonicalHash: nextCanonicalHash,
      },
    ];

    const snapshot = {
      version: existing.version,
      editedAt: now,
      editedBy: req.session!.username,
      actorRole: req.session!.role,
      reason,
      changedFields,
      fieldDiffs,
      previousCanonicalHash: existing.canonicalHash,
      newCanonicalHash: nextCanonicalHash,
      previousData: previousFields,
    };

    const updated: CertificateRecord = {
      ...nextCertBase,
      pdfVersions: nextPdfVersions,
      versionHistory: [snapshot, ...(existing.versionHistory ?? [])],
      canonicalHash: nextCanonicalHash,
    };

    await store.saveCertificate(updated);
    const adminEditReadBack = await store.getCertificateById(updated.id);
    if (
      !adminEditReadBack ||
      adminEditReadBack.id !== updated.id ||
      adminEditReadBack.certificateNumber !== updated.certificateNumber ||
      adminEditReadBack.scrappingRegNumber !== updated.scrappingRegNumber ||
      adminEditReadBack.version !== updated.version ||
      adminEditReadBack.ownerName !== updated.ownerName ||
      adminEditReadBack.vehicleRegNumber !== updated.vehicleRegNumber ||
      adminEditReadBack.canonicalHash !== updated.canonicalHash
    ) {
      res.status(503).json({
        error: 'Post-write verification failed while saving certificate edits. Please retry.',
        code: 'CERTIFICATE_SAVE_FAILURE',
      });
      return;
    }
    try {
      await store.appendCertificateVersion({
        id: `${updated.id}_v${updated.version}_${generateRecordId('ver')}`,
        certificateId: updated.id,
        certificateNumber: updated.certificateNumber,
        brand: existingBrand,
        version: updated.version,
        recordedAt: now,
        actor: req.session!.username,
        actorRole: req.session!.role,
        event: 'MODIFIED',
        reason,
        changedFields,
        fieldDiffs,
        previousCanonicalHash: existing.canonicalHash,
        canonicalHash: nextCanonicalHash,
        pdfStoragePath: updated.pdfStoragePath,
        data: nextFields,
      });
    } catch {
      // Embedded versionHistory remains complete
    }
    await store.addAuditLog({
      id: generateRecordId('aud'),
      timestamp: now,
      actor: req.session!.username,
      actorRole: req.session!.role,
      action: 'CERTIFICATE_EDITED',
      certificateId: updated.id,
      certificateNumber: updated.certificateNumber,
      reason,
      ipAddress: getClientIp(req),
      fieldDiffs,
      metadata: {
        brand: existingBrand,
        previousVersion: existing.version,
        newVersion: updated.version,
        changedFieldsCount: changedFields.length,
        changedFields: changedFields.join(', '),
        pdfStoragePath: updated.pdfStoragePath ?? '',
      },
    });

    res.json({ certificate: updated });
  });

  // Owner-Only Full Immutable Version History & Original Record Viewer
  router.get('/admin/certificates/:id/history', requireMainAdmin, async (req, res) => {
    const store = getStore();
    const id = sanitizeText(req.params.id, 100);
    const cert = await store.getCertificateById(id);
    if (!cert) {
      res.status(404).json({ error: 'Certificate not found.' });
      return;
    }
    let appendOnlyVersions: CertificateVersionDocument[] = [];
    try {
      appendOnlyVersions = await store.getCertificateVersions(cert.id);
    } catch {
      appendOnlyVersions = [];
    }
    const existingBrand = resolveCertificateBrand(cert);
    const originalRecord: OriginalCertificateSnapshot = cert.originalRecord ?? {
      version: 1,
      issuedAt: cert.createdAt,
      issuedBy: cert.createdBy,
      issuedByRole: cert.createdByRole,
      brand: existingBrand,
      certificateNumber: cert.certificateNumber,
      scrappingRegNumber: cert.scrappingRegNumber,
      canonicalHash:
        cert.versionHistory && cert.versionHistory.length > 0
          ? cert.versionHistory[cert.versionHistory.length - 1].previousCanonicalHash
          : cert.canonicalHash,
      qrToken: cert.qrToken,
      data:
        cert.versionHistory && cert.versionHistory.length > 0
          ? cert.versionHistory[cert.versionHistory.length - 1].previousData
          : extractCertificateCoreFields(cert),
    };
    res.json({
      certificate: cert,
      originalRecord,
      versionHistory: cert.versionHistory ?? [],
      appendOnlyVersions,
    });
  });

  // Protected Cancel (mandatory reason + protected password; reserved numbers remain locked forever)
  router.post('/admin/certificates/:id/cancel', requireMainAdmin, async (req: AuthedRequest, res) => {
    const store = getStore();
    const id = sanitizeText(req.params.id, 100);
    const body = (req.body ?? {}) as Record<string, unknown>;
    const protectedPassword = typeof body.protectedPassword === 'string' ? body.protectedPassword : '';
    const reason = sanitizeText(body.reason, 300);

    if (!reason || reason.length < 5) {
      res.status(400).json({ error: 'A mandatory cancellation reason (at least 5 characters) is required.' });
      return;
    }

    const authorized = await verifyProtectedPassword(protectedPassword, 'edit');
    if (!authorized) {
      res.status(403).json({ error: 'Invalid protected-action authorization password.' });
      return;
    }

    const existing = await store.getCertificateById(id);
    if (!existing) {
      res.status(404).json({ error: 'Certificate not found.' });
      return;
    }

    const now = new Date().toISOString();
    const cancelledBase: Omit<CertificateRecord, 'canonicalHash'> = {
      ...existing,
      status: 'CANCELLED',
      hashVersion: 2,
      cancelledAt: now,
      cancelledBy: req.session!.username,
      cancelReason: reason,
      updatedAt: now,
    };
    const updated: CertificateRecord = {
      ...cancelledBase,
      canonicalHash: computeCanonicalHashV2(cancelledBase),
    };

    await store.saveCertificate(updated);
    const cancelReadBack = await store.getCertificateById(updated.id);
    if (!cancelReadBack || cancelReadBack.status !== 'CANCELLED' || cancelReadBack.canonicalHash !== updated.canonicalHash) {
      res.status(503).json({ error: 'Post-write verification failed while cancelling certificate. Please retry.' });
      return;
    }
    try {
      await store.appendCertificateVersion({
        id: `${updated.id}_cancel_${generateRecordId('ver')}`,
        certificateId: updated.id,
        certificateNumber: updated.certificateNumber,
        brand: resolveCertificateBrand(updated),
        version: updated.version,
        recordedAt: now,
        actor: req.session!.username,
        actorRole: req.session!.role,
        event: 'CANCELLED',
        reason,
        changedFields: ['status'],
        previousCanonicalHash: existing.canonicalHash,
        canonicalHash: updated.canonicalHash,
        data: extractCertificateCoreFields(updated),
      });
    } catch {
      // non-fatal
    }
    await store.addAuditLog({
      id: generateRecordId('aud'),
      timestamp: now,
      actor: req.session!.username,
      actorRole: req.session!.role,
      action: 'CERTIFICATE_CANCELLED',
      certificateId: updated.id,
      certificateNumber: updated.certificateNumber,
      reason,
      ipAddress: getClientIp(req),
    });

    res.json({ certificate: updated });
  });

  // Protected Archive & Owner-Authorized Permanent Deletion
  // Default: Archive (SOFT_DELETED), permanently retained and restorable.
  // Permanent Deletion: Requires fresh Main Core Admin password + Protected Delete password +
  // explicit certificate number confirmation + PERMANENT DELETE phrase + healthy audit/backup gate + safety backup.
  router.delete('/admin/certificates/:id', requireMainAdmin, async (req: AuthedRequest, res) => {
    const store = getStore();
    const id = sanitizeText(req.params.id, 100);
    const body = (req.body ?? {}) as Record<string, unknown>;

    if (Array.isArray(body.ids) || body.bulk === true) {
      res.status(400).json({ error: 'Bulk deletion is strictly prohibited.' });
      return;
    }

    const deletePassword = typeof body.deletePassword === 'string' ? body.deletePassword : '';
    const mainAdminPassword = typeof body.mainAdminPassword === 'string' ? body.mainAdminPassword : '';
    const reason = sanitizeText(body.reason, 300);
    const permanent = body.permanent === true;
    const confirmPhrase = sanitizeText(body.confirmPhrase, 60);
    const confirmCertificateNumber = sanitizeText(body.confirmCertificateNumber, 40).toUpperCase();

    if (!reason || reason.length < 5) {
      res.status(400).json({ error: 'A mandatory deletion reason (at least 5 characters) is required.' });
      return;
    }

    const authorized = await verifyProtectedPassword(deletePassword, 'delete');
    if (!authorized) {
      res.status(403).json({ error: 'Invalid protected deletion password.' });
      return;
    }

    const existing = await store.getCertificateById(id);
    if (!existing) {
      res.status(404).json({ error: 'Certificate not found.' });
      return;
    }

    const now = new Date().toISOString();
    const existingBrand = resolveCertificateBrand(existing);

    if (permanent) {
      // 1. Fresh Main Core Admin owner authentication required for permanent deletion
      const credRes = await resolveAuthoritativeCredentials(store);
      if (
        !credRes.ok ||
        !credRes.creds ||
        !mainAdminPassword ||
        !verifyPassword(mainAdminPassword, credRes.creds.mainAdminPasswordHash)
      ) {
        res.status(403).json({
          error:
            'Permanent deletion requires fresh Main Core Admin password verification in addition to the protected deletion password.',
        });
        return;
      }

      // 2. Explicit certificate-number confirmation + exact confirmation phrase required
      if (
        !confirmCertificateNumber ||
        confirmCertificateNumber !== existing.certificateNumber.toUpperCase()
      ) {
        res.status(400).json({
          error: `Permanent deletion requires typing the exact certificate number (${existing.certificateNumber}) to confirm.`,
        });
        return;
      }

      if (confirmPhrase !== 'PERMANENT DELETE') {
        res.status(400).json({
          error: 'Permanent deletion requires typing exact confirmation phrase: PERMANENT DELETE',
        });
        return;
      }

      // 3. Health & Integrity Gate: Prevent permanent deletion if database or integrity checks are unhealthy
      const preDeleteAudit = await runReadOnlyIntegrityAudit(store);
      if (!preDeleteAudit.healthy) {
        res.status(409).json({
          error:
            'Permanent deletion is blocked because database health or integrity audit checks detected critical issues. Resolve integrity alerts first.',
          code: 'INTEGRITY_HEALTH_GATE_BLOCKED',
        });
        return;
      }

      // 4. Recovery safeguard: create & verify a pre-delete safety snapshot BEFORE permanent removal
      let safetyBackup;
      try {
        safetyBackup = await store.createBackup(req.session!.username, 'PRE_RESTORE_SAFETY');
        if (!safetyBackup.verified) {
          throw new Error('Safety backup could not be verified');
        }
      } catch {
        res.status(503).json({
          error:
            'Permanent deletion aborted because the mandatory pre-deletion safety backup failed. Existing record has been preserved.',
          code: 'BACKUP_HEALTH_GATE_BLOCKED',
        });
        return;
      }

      await store.permanentlyDeleteCertificate(existing.id);
      await store.addAuditLog({
        id: generateRecordId('aud'),
        timestamp: now,
        actor: req.session!.username,
        actorRole: req.session!.role,
        action: 'CERTIFICATE_PERMANENTLY_DELETED',
        certificateId: existing.id,
        certificateNumber: existing.certificateNumber,
        reason,
        ipAddress: getClientIp(req),
        metadata: {
          brand: existingBrand,
          ownerName: existing.ownerName,
          vehicleRegNumber: existing.vehicleRegNumber,
          deletedCanonicalHash: existing.canonicalHash,
          safetyBackupId: safetyBackup.id,
          reservedNumbersRetained: true,
        },
      });

      res.json({
        deleted: true,
        permanent: true,
        safetyBackupId: safetyBackup.id,
        certificateNumber: existing.certificateNumber,
      });
      return;
    }

    // Default: Archive (SOFT_DELETED — permanently stored in Supabase PostgreSQL archive, restorable anytime, never auto-deleted)
    const softDeletedBase: Omit<CertificateRecord, 'canonicalHash'> = {
      ...existing,
      status: 'SOFT_DELETED',
      hashVersion: 2,
      deletedAt: now,
      deletedBy: req.session!.username,
      deleteReason: reason,
      updatedAt: now,
    };
    const updated: CertificateRecord = {
      ...softDeletedBase,
      canonicalHash: computeCanonicalHashV2(softDeletedBase),
    };

    await store.saveCertificate(updated);
    const adminArchiveReadBack = await store.getCertificateById(updated.id);
    if (!adminArchiveReadBack || adminArchiveReadBack.status !== 'SOFT_DELETED' || adminArchiveReadBack.canonicalHash !== updated.canonicalHash) {
      res.status(503).json({ error: 'Post-write verification failed while archiving certificate. Please retry.' });
      return;
    }
    try {
      await store.appendCertificateVersion({
        id: `${updated.id}_archive_${generateRecordId('ver')}`,
        certificateId: updated.id,
        certificateNumber: updated.certificateNumber,
        brand: existingBrand,
        version: updated.version,
        recordedAt: now,
        actor: req.session!.username,
        actorRole: req.session!.role,
        event: 'ARCHIVED',
        reason,
        changedFields: ['status'],
        previousCanonicalHash: existing.canonicalHash,
        canonicalHash: updated.canonicalHash,
        data: extractCertificateCoreFields(updated),
      });
    } catch {
      // non-fatal
    }
    await store.addAuditLog({
      id: generateRecordId('aud'),
      timestamp: now,
      actor: req.session!.username,
      actorRole: req.session!.role,
      action: 'CERTIFICATE_SOFT_DELETED',
      certificateId: updated.id,
      certificateNumber: updated.certificateNumber,
      reason,
      ipAddress: getClientIp(req),
      metadata: {
        brand: existingBrand,
        archived: true,
        permanent: false,
        reservedNumbersRetained: true,
      },
    });

    res.json({ deleted: true, archived: true, permanent: false, certificate: updated });
  });

  router.post('/admin/certificates/:id/restore', requireMainAdmin, async (req: AuthedRequest, res) => {
    const store = getStore();
    const id = sanitizeText(req.params.id, 100);
    const body = (req.body ?? {}) as Record<string, unknown>;
    const protectedPassword = typeof body.protectedPassword === 'string' ? body.protectedPassword : '';
    const reason = sanitizeText(body.reason, 300);

    if (!reason || reason.length < 5) {
      res.status(400).json({ error: 'A restoration reason (at least 5 characters) is required.' });
      return;
    }

    const authorized = await verifyProtectedPassword(protectedPassword, 'edit');
    if (!authorized) {
      res.status(403).json({ error: 'Invalid protected-action authorization password.' });
      return;
    }

    const existing = await store.getCertificateById(id);
    if (!existing) {
      res.status(404).json({ error: 'Certificate not found.' });
      return;
    }

    const now = new Date().toISOString();
    const restoredBase: Omit<CertificateRecord, 'canonicalHash'> = {
      ...existing,
      status: existing.cancelledAt ? 'CANCELLED' : 'ACTIVE',
      hashVersion: 2,
      deletedAt: undefined,
      deletedBy: undefined,
      deleteReason: undefined,
      updatedAt: now,
    };
    const updated: CertificateRecord = {
      ...restoredBase,
      canonicalHash: computeCanonicalHashV2(restoredBase),
    };

    await store.saveCertificate(updated);
    const restoreReadBack = await store.getCertificateById(updated.id);
    if (!restoreReadBack || restoreReadBack.status !== updated.status || restoreReadBack.canonicalHash !== updated.canonicalHash) {
      res.status(503).json({ error: 'Post-write verification failed while restoring certificate. Please retry.' });
      return;
    }
    try {
      await store.appendCertificateVersion({
        id: `${updated.id}_restore_${generateRecordId('ver')}`,
        certificateId: updated.id,
        certificateNumber: updated.certificateNumber,
        brand: resolveCertificateBrand(updated),
        version: updated.version,
        recordedAt: now,
        actor: req.session!.username,
        actorRole: req.session!.role,
        event: 'RESTORED',
        reason,
        changedFields: ['status'],
        previousCanonicalHash: existing.canonicalHash,
        canonicalHash: updated.canonicalHash,
        data: extractCertificateCoreFields(updated),
      });
    } catch {
      // non-fatal
    }
    await store.addAuditLog({
      id: generateRecordId('aud'),
      timestamp: now,
      actor: req.session!.username,
      actorRole: req.session!.role,
      action: 'CERTIFICATE_RESTORED',
      certificateId: updated.id,
      certificateNumber: updated.certificateNumber,
      reason,
      ipAddress: getClientIp(req),
    });

    res.json({ certificate: updated });
  });

  // Read-Only Database Integrity & Backup Monitor (Main Core Admin / Owner Only)
  router.get('/admin/integrity-monitor', requireMainAdmin, async (req: AuthedRequest, res) => {
    const store = getStore();
    const report = await runReadOnlyIntegrityAudit(store);
    try {
      await store.addAuditLog({
        id: generateRecordId('aud'),
        timestamp: report.auditedAt,
        actor: req.session!.username,
        actorRole: req.session!.role,
        action: 'INTEGRITY_AUDIT_RUN',
        ipAddress: getClientIp(req),
        metadata: {
          readOnly: true,
          healthy: report.healthy,
          totalCertificates: report.counts.totalCertificates,
          parivahanCertificates: report.counts.parivahanCertificates,
          scrapRouteCertificates: report.counts.scrapRouteCertificates,
          integrityMismatches: report.counts.integrityMismatches,
          discrepancyCount: report.discrepancies.length,
        },
      });
    } catch {
      // non-fatal
    }
    res.json({ report });
  });

  // Owner-Only Full Authoritative Registry JSON Export
  router.get('/admin/export', requireMainAdmin, async (req: AuthedRequest, res) => {
    const store = getStore();
    const [certificates, reserved, vehicleRegistrationRegistry, certificateVersions, settings] =
      await Promise.all([
        store.getAllCertificates(),
        store.getAllReservedNumbers(),
        store.getAllVehicleRegistrationRecords().catch(() => []),
        store.getAllCertificateVersions().catch(() => []),
        store.getSettings(),
      ]);
    const exportedAt = new Date().toISOString();
    const pdfReferences = certificates.map((c) => ({
      certificateId: c.id,
      certificateNumber: c.certificateNumber,
      brand: resolveCertificateBrand(c),
      version: c.version,
      pdfStoragePath: c.pdfStoragePath ?? null,
      pdfVersions: c.pdfVersions ?? [],
      driveFileId: c.driveFileId ?? null,
      driveSyncStatus: c.driveSyncStatus,
    }));
    const payload = {
      schemaVersion: 3,
      exportedAt,
      exportedBy: req.session!.username,
      storageMode: store.mode,
      counts: {
        totalCertificates: certificates.length,
        parivahanCertificates: certificates.filter((c) => resolveCertificateBrand(c) === 'parivahan')
          .length,
        scrapRouteCertificates: certificates.filter(
          (c) => resolveCertificateBrand(c) === 'scrap_route'
        ).length,
        reservedCertNumbers: reserved.certNumbers.length,
        reservedRegNumbers: reserved.regNumbers.length,
        vehicleRegistrationRegistry: vehicleRegistrationRegistry.length,
        certificateVersions: certificateVersions.length,
      },
      certificates,
      reservedCertNumbers: reserved.certNumbers,
      reservedRegNumbers: reserved.regNumbers,
      vehicleRegistrationRegistry,
      certificateVersions,
      pdfReferences,
      settings,
    };
    const json = JSON.stringify(payload, null, 2);
    const sha256 = computeSha256(json);
    await store.addAuditLog({
      id: generateRecordId('aud'),
      timestamp: exportedAt,
      actor: req.session!.username,
      actorRole: req.session!.role,
      action: 'REGISTRY_EXPORTED',
      ipAddress: getClientIp(req),
      metadata: {
        certificateCount: certificates.length,
        sha256Checksum: sha256,
      },
    });
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader(
      'Content-Disposition',
      `attachment; filename="certificate_registry_export_${exportedAt.slice(0, 10)}.json"`
    );
    res.setHeader('X-Export-SHA256', sha256);
    res.send(json);
  });

  // Audit Logs
  router.get('/admin/audit-logs', requireMainAdmin, async (_req, res) => {
    const logs = await getStore().getAuditLogs(250);
    res.json({ logs });
  });

  // Backups & Disaster Recovery
  router.get('/admin/backups', requireMainAdmin, async (_req, res) => {
    const backups = await getStore().listBackups();
    res.json({ backups });
  });

  router.post('/admin/backups/create', requireMainAdmin, async (req: AuthedRequest, res) => {
    const store = getStore();
    try {
      const snapshot = await store.createBackup(req.session!.username, 'MANUAL');
      await store.addAuditLog({
        id: generateRecordId('aud'),
        timestamp: snapshot.createdAt,
        actor: req.session!.username,
        actorRole: req.session!.role,
        action: 'BACKUP_CREATED',
        ipAddress: getClientIp(req),
        metadata: {
          backupId: snapshot.id,
          certificateCount: snapshot.certificateCount,
          verified: snapshot.verified,
          sha256Checksum: snapshot.sha256Checksum,
        },
      });
      res.status(201).json({ backup: snapshot });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Manual backup failed';
      await store.addAuditLog({
        id: generateRecordId('aud'),
        timestamp: new Date().toISOString(),
        actor: req.session!.username,
        actorRole: req.session!.role,
        action: 'BACKUP_FAILED',
        ipAddress: getClientIp(req),
        reason: msg,
        metadata: { trigger: 'MANUAL' },
      });
      res.status(503).json({
        error: `Backup failed: ${msg}. Previous verified backups have been preserved.`,
      });
    }
  });

  router.get('/admin/backups/:id/download', requireMainAdmin, async (req, res) => {
    const store = getStore();
    const id = sanitizeText(req.params.id, 100);
    const data = await store.getBackupDownload(id);
    const safeFilename = data.filename.replace(/[^A-Za-z0-9._-]/g, '_');
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="${safeFilename}"`);
    res.setHeader('X-Backup-SHA256', data.sha256Checksum);
    res.send(data.payloadJson);
  });

  router.post('/admin/backups/:id/dry-run', requireMainAdmin, async (req: AuthedRequest, res) => {
    const store = getStore();
    const id = sanitizeText(req.params.id, 100);
    const result = await store.dryRunRestoreBackup(id);
    await store.addAuditLog({
      id: generateRecordId('aud'),
      timestamp: new Date().toISOString(),
      actor: req.session!.username,
      actorRole: req.session!.role,
      action: 'BACKUP_DRY_RUN',
      ipAddress: getClientIp(req),
      metadata: { backupId: id, checksumValid: result.checksumValid },
    });
    res.json({ dryRun: result });
  });

  // Isolated Staging Restore Verification (restores into a separate staging database first & audits integrity)
  router.post('/admin/backups/:id/staging-verify', requireMainAdmin, async (req: AuthedRequest, res) => {
    const store = getStore();
    const id = sanitizeText(req.params.id, 100);
    const stagingResult = await verifyBackupInStaging(store, id);
    await store.addAuditLog({
      id: generateRecordId('aud'),
      timestamp: stagingResult.verifiedAt,
      actor: req.session!.username,
      actorRole: req.session!.role,
      action: 'BACKUP_STAGING_VERIFIED',
      ipAddress: getClientIp(req),
      metadata: {
        backupId: id,
        checksumValid: stagingResult.checksumValid,
        stagingRestoredCount: stagingResult.stagingRestoredCount,
        stagingIntegrityHealthy: stagingResult.stagingIntegrityHealthy,
        safeForProductionRecovery: stagingResult.safeForProductionRecovery,
      },
    });
    res.json({ stagingResult });
  });

  router.post('/admin/backups/:id/restore', requireMainAdmin, async (req: AuthedRequest, res) => {
    const store = getStore();
    const id = sanitizeText(req.params.id, 100);
    const body = (req.body ?? {}) as Record<string, unknown>;
    const protectedPassword = typeof body.protectedPassword === 'string' ? body.protectedPassword : '';
    const confirmPhrase = sanitizeText(body.confirmPhrase, 60);

    if (confirmPhrase !== 'CONFIRM RESTORE') {
      res.status(400).json({ error: 'Type exact phrase CONFIRM RESTORE to execute restore.' });
      return;
    }

    const authorized = await verifyProtectedPassword(protectedPassword, 'delete');
    if (!authorized) {
      res.status(403).json({ error: 'Invalid protected authorization password.' });
      return;
    }

    // Automatically verify backup integrity inside an isolated staging store BEFORE mutating production
    const stagingCheck = await verifyBackupInStaging(store, id);
    if (!stagingCheck.safeForProductionRecovery) {
      res.status(409).json({
        error:
          'Production restore blocked: isolated staging verification detected checksum or integrity discrepancies. Production database was NOT modified.',
        stagingResult: stagingCheck,
      });
      return;
    }

    const result = await store.restoreBackup(id, req.session!.username);
    await store.addAuditLog({
      id: generateRecordId('aud'),
      timestamp: new Date().toISOString(),
      actor: req.session!.username,
      actorRole: req.session!.role,
      action: 'BACKUP_RESTORED',
      ipAddress: getClientIp(req),
      metadata: {
        backupId: id,
        restoredCount: result.restoredCount,
        safetyBackupId: result.safetyBackupId,
        stagingVerified: true,
      },
    });

    res.json({ success: true, ...result, stagingResult: stagingCheck });
  });

  // Scheduled Cron Backup Route (Protected via CRON_SECRET, GET/POST only, 10-min idempotent)
  router.all('/cron/backup', async (req, res) => {
    if (req.method !== 'POST' && req.method !== 'GET') {
      res.setHeader('Allow', 'GET, POST');
      res.status(405).json({ error: 'Method not allowed. Use POST (preferred) or GET.' });
      return;
    }
    const configuredSecret = process.env.CRON_SECRET?.trim();
    if (!configuredSecret) {
      res.status(503).json({ error: 'CRON_SECRET is not configured on this server.' });
      return;
    }
    const authHeader = req.headers.authorization || '';
    const provided = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
    if (!provided || !timingSafeStringEqual(provided, configuredSecret)) {
      res.status(401).json({ error: 'Unauthorized cron trigger.' });
      return;
    }
    const store = getStore();
    const force = String(req.query.force || '').toLowerCase() === 'true';
    try {
      if (!force) {
        const existingBackups = await store.listBackups();
        const recentScheduled = existingBackups.find(
          (b) =>
            b.verified &&
            b.trigger === 'SCHEDULED' &&
            Date.now() - new Date(b.createdAt).getTime() < 10 * 60 * 1000
        );
        if (recentScheduled) {
          res.json({
            success: true,
            deduplicated: true,
            backup: recentScheduled,
            integrityAudit: null,
          });
          return;
        }
      }
      const snapshot = await store.createBackup('cron-scheduler', 'SCHEDULED');
      await store.addAuditLog({
        id: generateRecordId('aud'),
        timestamp: snapshot.createdAt,
        actor: 'cron-scheduler',
        actorRole: 'system',
        action: 'BACKUP_CREATED',
        metadata: {
          trigger: 'SCHEDULED',
          backupId: snapshot.id,
          certificateCount: snapshot.certificateCount,
          verified: snapshot.verified,
          sha256Checksum: snapshot.sha256Checksum,
        },
      });
      let integritySummary: {
        healthy: boolean;
        totalCertificates: number;
        integrityMismatches: number;
        duplicateWarnings: number;
        missingDrivePdfs: number;
        auditedAt: string;
      } | null = null;
      try {
        const audit = await runReadOnlyIntegrityAudit(store);
        integritySummary = {
          healthy: audit.healthy,
          totalCertificates: audit.counts.totalCertificates,
          integrityMismatches: audit.counts.integrityMismatches,
          duplicateWarnings: audit.counts.duplicateWarnings,
          missingDrivePdfs: audit.counts.missingDrivePdfs,
          auditedAt: audit.auditedAt,
        };
        await store.addAuditLog({
          id: generateRecordId('aud'),
          timestamp: audit.auditedAt,
          actor: 'cron-scheduler',
          actorRole: 'system',
          action: 'INTEGRITY_AUDIT_RUN',
          metadata: {
            readOnly: true,
            trigger: 'SCHEDULED',
            healthy: audit.healthy,
            totalCertificates: audit.counts.totalCertificates,
            integrityMismatches: audit.counts.integrityMismatches,
            duplicateWarnings: audit.counts.duplicateWarnings,
            missingDrivePdfs: audit.counts.missingDrivePdfs,
          },
        });
      } catch {
        // Non-fatal: verified backup snapshot is already safely stored
      }
      res.json({ success: true, backup: snapshot, integrityAudit: integritySummary });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Scheduled backup failed';
      try {
        await store.addAuditLog({
          id: generateRecordId('aud'),
          timestamp: new Date().toISOString(),
          actor: 'cron-scheduler',
          actorRole: 'system',
          action: 'BACKUP_FAILED',
          reason: msg,
          metadata: { trigger: 'SCHEDULED' },
        });
        await store.addSystemError({
          id: generateRecordId('err'),
          timestamp: new Date().toISOString(),
          route: '/api/cron/backup',
          method: req.method,
          code: 'BACKUP_FAILED',
          message: `Scheduled daily backup failed (previous good backups preserved): ${msg}`,
        });
      } catch {
        // avoid cascading failure
      }
      res.status(503).json({
        success: false,
        error: `Scheduled backup failed: ${msg}. Previous verified backups remain preserved.`,
      });
    }
  });

  // Settings & Password Rotation
  router.get('/admin/settings', requireMainAdmin, async (_req, res) => {
    const store = getStore();
    const [settings, credRes] = await Promise.all([
      store.getSettings(),
      resolveAuthoritativeCredentials(store),
    ]);
    const creds = credRes.ok ? credRes.creds : null;
    const envUsername = normalizeEnvCredentialValue(process.env.ADMIN_USERNAME);
    const staleMakerEnvIgnored = Boolean(
      creds &&
        (normalizeEnvCredentialValue(process.env.ADMIN_PASSWORD) ||
          normalizeEnvCredentialValue(process.env.MAIN_ADMIN_PASSWORD) ||
          (envUsername && envUsername.toLowerCase() !== creds.makerUsername.toLowerCase()))
    );
    res.json({
      settings,
      envManagedCredentials: false,
      makerPasswordEnvManaged: false,
      makerAuthSource: creds ? 'supabase' : hasEnvCredentialsConfigured() ? 'env_bootstrap_pending' : 'unconfigured',
      staleMakerEnvIgnored,
      makerUsername:
        creds?.makerUsername ||
        envUsername ||
        (hasAnyEnvPasswordConfigured() ? DEFAULT_MAKER_USERNAME : ''),
      driveEnvConfigured: Boolean(
        process.env.GOOGLE_DRIVE_CLIENT_EMAIL?.trim() &&
          process.env.GOOGLE_DRIVE_PRIVATE_KEY?.trim()
      ),
      storageMode: store.mode,
      databaseHost: store.databaseHost,
      databaseSchema: store.databaseSchema,
    });
  });

  router.put('/admin/settings', requireMainAdmin, async (req: AuthedRequest, res) => {
    const store = getStore();
    const current = await store.getSettings();
    const body = (req.body ?? {}) as Record<string, unknown>;
    const now = new Date().toISOString();

    const retention = Number(body.backupRetentionDays ?? current.backupRetentionDays);
    const updated: SystemSettings = {
      facilityName: sanitizeText(body.facilityName, 140) || current.facilityName,
      facilityRvsfCode: sanitizeText(body.facilityRvsfCode, 60) || current.facilityRvsfCode,
      facilityAddress: sanitizeText(body.facilityAddress, 250) || current.facilityAddress,
      facilityPhone: sanitizeText(body.facilityPhone, 40) || current.facilityPhone,
      facilityEmail: sanitizeText(body.facilityEmail, 120) || current.facilityEmail,
      authorizedSignatory: sanitizeText(body.authorizedSignatory, 100) || current.authorizedSignatory,
      signatoryDesignation: sanitizeText(body.signatoryDesignation, 100) || current.signatoryDesignation,
      publicDomain: sanitizeText(body.publicDomain, 160),
      backupRetentionDays: Number.isFinite(retention) && retention >= 7 && retention <= 3650 ? Math.round(retention) : 90,
      driveSyncEnabled: Boolean(body.driveSyncEnabled),
      driveFolderId: sanitizeText(body.driveFolderId, 160),
      updatedAt: now,
      updatedBy: req.session!.username,
    };

    await store.saveSettings(updated);
    await store.addAuditLog({
      id: generateRecordId('aud'),
      timestamp: now,
      actor: req.session!.username,
      actorRole: req.session!.role,
      action: 'SETTINGS_UPDATED',
      ipAddress: getClientIp(req),
    });

    res.json({ settings: updated });
  });

  // Password rotation + immediate global session invalidation (Supabase authoritative for all roles)
  router.post('/admin/rotate-passwords', requireMainAdmin, async (req: AuthedRequest, res) => {
    const store = getStore();
    const credRes = await resolveAuthoritativeCredentials(store);
    if (!credRes.ok || !credRes.creds) {
      res.status(400).json({ error: 'Stored credentials not found.' });
      return;
    }
    const creds = credRes.creds;

    const body = (req.body ?? {}) as Record<string, unknown>;
    const currentMainPassword = normalizeAuthPasswordInput(body.currentMainPassword);
    if (!verifyPassword(currentMainPassword, creds.mainAdminPasswordHash)) {
      res.status(403).json({ error: 'Current Main Core Admin password is incorrect.' });
      return;
    }

    const nextMakerUsername = normalizeAuthUsernameInput(body.makerUsername) || creds.makerUsername;
    const newMakerPassword = normalizeAuthPasswordInput(body.newMakerPassword);
    const newMainAdminPassword = normalizeAuthPasswordInput(body.newMainAdminPassword);
    const newProtectedPassword = normalizeAuthPasswordInput(body.newProtectedPassword);

    if (
      (newMakerPassword && newMakerPassword.length < 8) ||
      (newMainAdminPassword && newMainAdminPassword.length < 8) ||
      (newProtectedPassword && newProtectedPassword.length < 8)
    ) {
      res.status(400).json({ error: 'Any new password must be at least 8 characters long.' });
      return;
    }

    const nextMakerHash = newMakerPassword ? hashPassword(newMakerPassword) : creds.makerPasswordHash;
    const nextMainHash = newMainAdminPassword ? hashPassword(newMainAdminPassword) : creds.mainAdminPasswordHash;
    const nextProtectedHash = newProtectedPassword ? hashPassword(newProtectedPassword) : creds.protectedPasswordHash;

    if (
      (newMakerPassword && !verifyPassword(newMakerPassword, nextMakerHash)) ||
      (newMainAdminPassword && !verifyPassword(newMainAdminPassword, nextMainHash)) ||
      (newProtectedPassword && !verifyPassword(newProtectedPassword, nextProtectedHash))
    ) {
      res.status(500).json({ error: 'Internal password hash self-check failed. No changes were written.' });
      return;
    }

    const now = new Date().toISOString();
    const nextVersion = creds.sessionVersion + 1;
    const updatedCreds: StoredCredentials = {
      ...creds,
      makerUsername: nextMakerUsername,
      makerPasswordHash: nextMakerHash,
      mainAdminPasswordHash: nextMainHash,
      protectedPasswordHash: nextProtectedHash,
      deletePasswordHash: newProtectedPassword ? nextProtectedHash : creds.deletePasswordHash,
      sessionVersion: nextVersion,
      updatedAt: now,
    };

    await store.saveCredentials(updatedCreds);
    await clearAllAuthFailuresShared(store);

    // Issue fresh server-side session on new sessionVersion so current admin stays signed in while all prior sessions terminate
    const { token, session } = await issueServerSession(store, res, {
      username: 'Main Core Admin',
      role: 'main_admin',
      sessionVersion: nextVersion,
    });

    await store.addAuditLog({
      id: generateRecordId('aud'),
      timestamp: now,
      actor: req.session!.username,
      actorRole: req.session!.role,
      action: 'PASSWORD_ROTATED',
      ipAddress: getClientIp(req),
      reason: 'Rotated server-side scrypt credentials in Supabase PostgreSQL and incremented sessionVersion',
      metadata: { newSessionVersion: nextVersion, authSource: 'supabase' },
    });

    res.json({
      success: true,
      session,
      token,
      message: 'Credentials rotated in Supabase PostgreSQL. All previous Maker and Admin sessions have been invalidated.',
    });
  });

  // Dedicated Maker-Only Password Rotation (Supabase is authoritative; updates ONLY makerPasswordHash, preserves username & Main Core Admin)
  router.post('/admin/rotate-maker-password', requireMainAdmin, async (req: AuthedRequest, res) => {
    const store = getStore();
    const credRes = await resolveAuthoritativeCredentials(store);
    if (!credRes.ok) {
      logAuthDiagnostic({
        role: 'main_admin',
        code: credRes.code,
        source: 'supabase',
        ip: getClientIp(req),
        detail: credRes.detail,
      });
      res.status(credRes.code === 'DATABASE_CONNECTION_FAILURE' ? 503 : 500).json({
        error: 'Unable to read stored credentials from Supabase PostgreSQL.',
      });
      return;
    }

    const creds = credRes.creds;
    if (!creds) {
      res.status(404).json({ error: 'Stored primary_credentials record not found.' });
      return;
    }

    const body = (req.body ?? {}) as Record<string, unknown>;
    const currentMainPassword = normalizeAuthPasswordInput(body.currentMainPassword);
    const newMakerPassword = normalizeAuthPasswordInput(body.newMakerPassword);

    if (!verifyPassword(currentMainPassword, creds.mainAdminPasswordHash)) {
      res.status(403).json({ error: 'Current Main Core Admin password is incorrect.' });
      return;
    }

    if (newMakerPassword.length < 8) {
      res.status(400).json({ error: 'New Maker password must be at least 8 characters long.' });
      return;
    }

    const nextHash = hashPassword(newMakerPassword);
    const selfCheck = validateScryptHashFormat(nextHash);
    if (!selfCheck.valid || !verifyPassword(newMakerPassword, nextHash)) {
      res.status(500).json({ error: 'Internal password hash self-check failed. No changes were written.' });
      return;
    }

    const now = new Date().toISOString();
    const nextVersion = creds.sessionVersion + 1;
    const updatedCreds: StoredCredentials = {
      ...creds,
      // Explicitly update ONLY makerPasswordHash, sessionVersion, and updatedAt
      makerPasswordHash: nextHash,
      sessionVersion: nextVersion,
      updatedAt: now,
    };

    await store.saveCredentials(updatedCreds);

    // Read back from Supabase to verify persisted hash integrity before returning success
    const reloaded = await store.getCredentials();
    if (!reloaded || !verifyPassword(newMakerPassword, reloaded.makerPasswordHash)) {
      res.status(500).json({ error: 'Post-write credential verification failed. Please retry.' });
      return;
    }

    await clearAllAuthFailuresShared(store);

    const { token, session } = await issueServerSession(store, res, {
      username: 'Main Core Admin',
      role: 'main_admin',
      sessionVersion: nextVersion,
    });

    await store.addAuditLog({
      id: generateRecordId('aud'),
      timestamp: now,
      actor: req.session!.username,
      actorRole: req.session!.role,
      action: 'PASSWORD_ROTATED',
      ipAddress: getClientIp(req),
      reason: 'Rotated Maker password hash only in Supabase PostgreSQL (username and Main Core Admin password unchanged)',
      metadata: { scope: 'maker_only', authSource: 'supabase', newSessionVersion: nextVersion },
    });

    res.json({
      success: true,
      session,
      token,
      makerUsername: reloaded.makerUsername,
      message: 'Maker password updated in Supabase PostgreSQL with a new salted scrypt hash. Previous sessions have been invalidated.',
    });
  });

  // Main Core Admin Only: Safely clear erroneous/expired login & PIN rate-limit lockouts globally
  // without changing any passwords, usernames, active sessions, or certificate records.
  router.post('/admin/clear-lockouts', requireMainAdmin, async (req: AuthedRequest, res) => {
    const store = getStore();
    const body = (req.body ?? {}) as Record<string, unknown>;
    const rawScope = typeof body.scope === 'string' ? body.scope.trim() : 'all';
    const validScopes = new Set(['all', 'maker', 'scrap_route_pin', 'main_admin']);
    if (!validScopes.has(rawScope)) {
      res.status(400).json({ error: 'Invalid lockout scope. Expected all, maker, scrap_route_pin, or main_admin.' });
      return;
    }

    const scopeArg: AuthRateLimitScope | undefined =
      rawScope === 'all' ? undefined : (rawScope as AuthRateLimitScope);
    const clearedCount = await clearAllAuthFailuresShared(store, scopeArg);

    try {
      await store.addAuditLog({
        id: generateRecordId('aud'),
        timestamp: new Date().toISOString(),
        actor: req.session!.username,
        actorRole: req.session!.role,
        action: 'AUTH_LOCKOUTS_CLEARED',
        ipAddress: getClientIp(req),
        reason: `Cleared ${rawScope} login/PIN lockout records without modifying any passwords or certificates`,
        metadata: { scope: rawScope, clearedCount },
      });
    } catch {
      // non-fatal
    }

    res.json({
      success: true,
      scope: rawScope,
      clearedCount,
      message: `Cleared ${rawScope === 'all' ? 'all' : rawScope} temporary login/PIN lockouts globally without modifying any passwords or certificates.`,
    });
  });

  // Platform Health, Drive Sync Logs & Retry
  router.get('/admin/health', requireMainAdmin, async (_req, res) => {
    const store = getStore();
    const [probe, errors, driveLogs, reserved] = await Promise.all([
      store.ping(),
      store.getSystemErrors(50),
      store.getDriveSyncLogs(50),
      store.getReservedCounts(),
    ]);

    res.json({
      status: probe.ok ? 'healthy' : 'degraded',
      storageMode: store.mode,
      databaseConnected: store.mode === 'supabase' ? probe.ok : false,
      storageLatencyMs: probe.latencyMs,
      storageMessage: probe.message,
      databaseHost: store.databaseHost,
      databaseSchema: store.databaseSchema,
      nodeVersion: process.version,
      uptimeSeconds: Math.round(process.uptime()),
      reservedCertNumbers: reserved.certCount,
      reservedRegNumbers: reserved.regCount,
      driveConfigured: isDriveConfigured(),
      recentErrors: errors,
      driveLogs,
    });
  });

  // Owner-Only, Secret-Free Configuration Health Check (Read-Only, Zero Secret Exposure)
  router.get('/admin/config-health', requireMainAdmin, async (_req, res) => {
    const store = getStore();
    const [probe, rawCreds] = await Promise.all([
      store.ping(),
      store.getCredentials().catch(() => null),
    ]);

    const mainAdminEnvVarSet = Boolean(normalizeEnvCredentialValue(process.env.MAIN_ADMIN_PASSWORD));
    const protectedEnvVarSet = Boolean(
      normalizeEnvCredentialValue(process.env.ADMIN_PROTECTED_PASSWORD) ||
        normalizeEnvCredentialValue(process.env.ADMIN_DELETE_PASSWORD)
    );

    const authoritativeSource: AdminConfigHealth['mainAdminCredentialSource']['authoritativeSource'] =
      rawCreds
        ? 'supabase_admins_primary_credentials'
        : hasEnvCredentialsConfigured()
          ? 'env_bootstrap_pending'
          : 'unconfigured';

    let mainAdminHashFormat: AdminConfigHealth['mainAdminHashFormat'] = { status: 'missing' };
    if (rawCreds?.mainAdminPasswordHash) {
      const check = validateScryptHashFormat(rawCreds.mainAdminPasswordHash);
      mainAdminHashFormat = check.valid
        ? { status: 'valid' }
        : { status: 'invalid', reason: check.reason };
    } else if (!rawCreds && mainAdminEnvVarSet) {
      const envVal = normalizeEnvCredentialValue(process.env.MAIN_ADMIN_PASSWORD);
      if (envVal.startsWith('scrypt$')) {
        const check = validateScryptHashFormat(envVal);
        mainAdminHashFormat = check.valid
          ? { status: 'valid' }
          : { status: 'invalid', reason: check.reason };
      } else {
        mainAdminHashFormat = { status: 'valid' };
      }
    }

    let protectedActionHashFormat: AdminConfigHealth['protectedActionHashFormat'] = { status: 'missing' };
    const storedProtectedHash = rawCreds?.protectedPasswordHash || rawCreds?.deletePasswordHash;
    if (storedProtectedHash) {
      const check = validateScryptHashFormat(storedProtectedHash);
      protectedActionHashFormat = check.valid
        ? { status: 'valid' }
        : { status: 'invalid', reason: check.reason };
    } else if (!rawCreds && (protectedEnvVarSet || mainAdminEnvVarSet)) {
      const envProt =
        normalizeEnvCredentialValue(process.env.ADMIN_PROTECTED_PASSWORD) ||
        normalizeEnvCredentialValue(process.env.ADMIN_DELETE_PASSWORD) ||
        normalizeEnvCredentialValue(process.env.MAIN_ADMIN_PASSWORD);
      if (envProt.startsWith('scrypt$')) {
        const check = validateScryptHashFormat(envProt);
        protectedActionHashFormat = check.valid
          ? { status: 'valid' }
          : { status: 'invalid', reason: check.reason };
      } else {
        protectedActionHashFormat = { status: 'valid' };
      }
    }

    const pinConfig = getConfiguredScrapRoutePin();
    const scrapRoutePin: AdminConfigHealth['scrapRoutePin'] = !pinConfig.configured
      ? { status: 'missing', sourceEnvVar: null, mode: null }
      : !pinConfig.valid
        ? {
            status: 'invalid_format',
            sourceEnvVar: pinConfig.source,
            mode: 'scrypt',
            reason: pinConfig.reason,
          }
        : {
            status: 'configured',
            sourceEnvVar: pinConfig.source,
            mode: pinConfig.mode,
          };

    const sessionSecret = getSessionSecretStatus();
    const deploymentContext: AdminConfigHealth['deploymentContext'] =
      process.env.VERCEL_ENV === 'production'
        ? 'vercel_production'
        : process.env.VERCEL_ENV === 'preview' || process.env.VERCEL === '1'
          ? 'vercel_preview'
          : 'local_or_custom';

    const makerEnvSet = Boolean(
      normalizeEnvCredentialValue(process.env.ADMIN_USERNAME) ||
        normalizeEnvCredentialValue(process.env.ADMIN_PASSWORD)
    );
    let makerCredentialHealth: NonNullable<AdminConfigHealth['makerCredentialHealth']> = {
      username: rawCreds?.makerUsername ?? null,
      hashFormat: 'missing',
      staleEnvVarsIgnored: Boolean(rawCreds && makerEnvSet),
    };
    if (rawCreds?.makerPasswordHash) {
      const check = validateScryptHashFormat(rawCreds.makerPasswordHash);
      makerCredentialHealth = check.valid
        ? {
            username: rawCreds.makerUsername || null,
            hashFormat: 'valid',
            staleEnvVarsIgnored: makerEnvSet,
          }
        : {
            username: rawCreds.makerUsername || null,
            hashFormat: 'invalid',
            staleEnvVarsIgnored: makerEnvSet,
            reason: check.reason,
          };
    } else if (!rawCreds && normalizeEnvCredentialValue(process.env.ADMIN_PASSWORD)) {
      const envMaker = normalizeEnvCredentialValue(process.env.ADMIN_PASSWORD);
      const envUser = normalizeEnvCredentialValue(process.env.ADMIN_USERNAME) || DEFAULT_MAKER_USERNAME;
      if (envMaker.startsWith('scrypt$')) {
        const check = validateScryptHashFormat(envMaker);
        makerCredentialHealth = check.valid
          ? { username: envUser, hashFormat: 'valid', staleEnvVarsIgnored: false }
          : { username: envUser, hashFormat: 'invalid', staleEnvVarsIgnored: false, reason: check.reason };
      } else {
        makerCredentialHealth = { username: envUser, hashFormat: 'valid', staleEnvVarsIgnored: false };
      }
    }

    const payload: AdminConfigHealth = {
      checkedAt: new Date().toISOString(),
      authEngineVersion: AUTH_ENGINE_VERSION,
      deploymentCommit: process.env.VERCEL_GIT_COMMIT_SHA?.trim().slice(0, 7) || null,
      deploymentContext,
      mainAdminCredentialSource: {
        status: rawCreds?.mainAdminPasswordHash || mainAdminEnvVarSet ? 'configured' : 'missing',
        authoritativeSource,
        mainAdminEnvVarSet,
        protectedEnvVarSet,
        staleEnvVarsIgnored: Boolean(rawCreds && (mainAdminEnvVarSet || protectedEnvVarSet)),
      },
      mainAdminHashFormat,
      makerCredentialHealth,
      protectedActionHashFormat,
      scrapRoutePin,
      sessionSigningSecret: sessionSecret,
      cronBackupSecretConfigured: Boolean(process.env.CRON_SECRET?.trim()),
      databaseConnection: {
        status: store.mode === 'supabase' && probe.ok ? 'connected' : 'failed',
        storageMode: store.mode,
        databaseHost: store.databaseHost,
        databaseSchema: store.databaseSchema,
        latencyMs: probe.latencyMs,
        message: probe.message,
      },
    };

    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
    res.json(payload);
  });

  router.post('/admin/drive-sync/:id/retry', requireMainAdmin, async (req, res) => {
    const store = getStore();
    const id = sanitizeText(req.params.id, 100);
    const cert = await store.getCertificateById(id);
    if (!cert) {
      res.status(404).json({ error: 'Certificate not found.' });
      return;
    }
    const settings = await store.getSettings();
    if (!settings.driveSyncEnabled || !isDriveConfigured(settings.driveFolderId)) {
      res.status(400).json({
        error: 'Google Drive integration is not enabled or service account environment variables are not configured.',
      });
      return;
    }
    void syncCertificateToDriveInBackground(store, cert, 2);
    res.json({ queued: true, certificateNumber: cert.certificateNumber });
  });

  router.use((_req, res) => {
    res.status(404).json({ error: 'API endpoint not found.' });
  });

  app.use('/api', router);

  // Centralized API Error Handler
  app.use(async (err: unknown, req: Request, res: Response, _next: NextFunction) => {
    const errObj = err as NodeJS.ErrnoException & { status?: number; type?: string };
    const requestId = (req as Request & { requestId?: string }).requestId || 'unknown';
    if (errObj?.code === 'SUPABASE_UNCONFIGURED') {
      res.status(503).json({ error: errObj.message, requestId });
      return;
    }
    if (errObj?.code === 'SESSION_SECRET_INVALID_OR_MISSING') {
      res.status(503).json({
        error: 'Authentication service requires a valid 64-character hexadecimal ADMIN_SESSION_SECRET.',
        code: 'SESSION_SECRET_INVALID_OR_MISSING',
        requestId,
      });
      return;
    }
    if (errObj?.type === 'entity.too.large' || errObj?.status === 413) {
      res.status(413).json({ error: 'Request payload is too large (max 512 KB).', requestId });
      return;
    }
    if (err instanceof SyntaxError && errObj?.status === 400) {
      res.status(400).json({ error: 'Malformed JSON request body.', requestId });
      return;
    }
    const message = sanitizeDiagnosticDetail(
      err instanceof Error ? err.message : 'Internal server error'
    ) || 'Internal server error';
    const safeRoute = sanitizeDiagnosticDetail(req.originalUrl) || req.path;
    console.error(
      JSON.stringify({
        event: 'SERVER_ERROR',
        timestamp: new Date().toISOString(),
        requestId,
        method: req.method,
        route: safeRoute,
        message,
      })
    );
    try {
      await getStore().addSystemError({
        id: generateRecordId('err'),
        timestamp: new Date().toISOString(),
        route: safeRoute,
        method: req.method,
        message: `[${requestId}] ${message}`,
      });
    } catch {
      // avoid cascading failure during error reporting
    }
    res.status(500).json({ error: 'An unexpected server error occurred. Please retry.', requestId });
  });

  return app;
}
