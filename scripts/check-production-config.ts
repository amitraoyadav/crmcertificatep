import 'dotenv/config';
import readline from 'node:readline';
import { Writable } from 'node:stream';
import {
  getSessionSecretStatus,
  timingSafeStringEqual,
  validateScryptHashFormat,
  verifyPassword,
} from '../src/server/crypto.js';
import { AUTH_ENGINE_VERSION } from '../src/server/app.js';
import {
  FirestoreRestStore,
  normalizeFirestoreEnvValue,
  normalizePrivateKey,
} from '../src/server/store.js';

/**
 * Owner-Only, Secret-Free Production Configuration Health Check & Live Verification CLI.
 *
 * Strictly READ-ONLY (zero Firestore writes, zero credential changes, zero test certificates):
 * - Inspects Main Core Admin credential source & scrypt hash format (without displaying hashes)
 * - Inspects Scrap Route PIN configuration status (configured / missing / invalid_format)
 * - Inspects Session signing secret status (configured / missing)
 * - Inspects Firebase / Firestore connectivity (connected / failed)
 * - Optional `--test-admin-password` performs a read-only hidden comparison against Firestore & env
 * - Optional `--test-maker-login` checks exact stored Maker username & verifies a hidden password against Firestore
 * - Optional `--clear-lockouts` safely clears ONLY `auth_rate_limits` cooldown docs (never touches credentials or certificates)
 * - Optional `--url https://your-site.vercel.app [--verify-live]` tests the actual deployed
 *   Vercel production endpoints end-to-end without modifying any certificates or credentials.
 *
 * Usage:
 *   npm run check:prod-config
 *   npm run check:prod-config -- --test-maker-login
 *   npm run check:prod-config -- --clear-lockouts
 *   npm run check:prod-config -- --test-admin-password
 *   npm run check:prod-config -- --url https://your-live-site.vercel.app
 *   npm run check:prod-config -- --url https://your-live-site.vercel.app --verify-live
 */

function getArgValue(flag: string): string | undefined {
  const idx = process.argv.indexOf(flag);
  if (idx >= 0 && process.argv[idx + 1]) {
    return process.argv[idx + 1].trim().replace(/\/+$/, '');
  }
  return undefined;
}

function normalizeEnvSecret(value: string | undefined): string {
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
  cleaned = cleaned.replace(/(?:\\r|\\n)+$/g, '').trim();
  if (cleaned.startsWith('scrypt\\$')) {
    cleaned = cleaned.replace(/\\\$/g, '$');
  }
  return cleaned;
}

function promptLine(promptText: string): Promise<string> {
  return new Promise((resolve) => {
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
    rl.question(promptText, (answer) => {
      rl.close();
      resolve(answer.trim());
    });
  });
}

function promptHidden(promptText: string): Promise<string> {
  return new Promise((resolve) => {
    const muted = new Writable({
      write(_chunk, _encoding, callback) {
        callback();
      },
    });
    process.stdout.write(promptText);
    const rl = readline.createInterface({ input: process.stdin, output: muted, terminal: true });
    rl.question('', (answer) => {
      rl.close();
      process.stdout.write('\n');
      resolve(answer);
    });
  });
}

function inspectScrapRoutePinEnv(): {
  status: 'configured' | 'missing' | 'invalid_format';
  source: 'SCRAP_ROUTE_PIN' | 'SCRAP_ROUTE_PIN_HASH' | null;
  mode: 'plaintext' | 'scrypt' | null;
  reason?: string;
} {
  const primary = normalizeEnvSecret(process.env.SCRAP_ROUTE_PIN);
  const legacy = normalizeEnvSecret(process.env.SCRAP_ROUTE_PIN_HASH);
  const source = primary ? 'SCRAP_ROUTE_PIN' : legacy ? 'SCRAP_ROUTE_PIN_HASH' : null;
  const raw = primary || legacy;
  if (!source || !raw) {
    return { status: 'missing', source: null, mode: null };
  }
  if (raw.startsWith('scrypt$')) {
    const check = validateScryptHashFormat(raw);
    return check.valid
      ? { status: 'configured', source, mode: 'scrypt' }
      : { status: 'invalid_format', source, mode: 'scrypt', reason: check.reason };
  }
  return { status: 'configured', source, mode: 'plaintext' };
}

async function runLiveUrlChecks(origin: string, verifyLive: boolean): Promise<void> {
  console.log('\nParivahan Scrappers — Live Production Configuration Check');
  console.log('=========================================================');
  console.log(`Target URL : ${origin}`);

  const healthRes = await fetch(`${origin}/api/health`, {
    headers: { 'X-Requested-With': 'XMLHttpRequest' },
  });
  const health = (await healthRes.json()) as Record<string, unknown>;

  const statusRes = await fetch(`${origin}/api/auth/status`, {
    headers: { 'X-Requested-With': 'XMLHttpRequest' },
  });
  const status = (await statusRes.json()) as Record<string, unknown>;

  const firebaseConnected = Boolean(health.firestoreConnected);
  const sessionSecretConfigured = Boolean(health.sessionSecretConfigured);
  const scrapRoutePinStatus =
    typeof status.scrapRoutePinStatus === 'string'
      ? status.scrapRoutePinStatus
      : status.scrapRoutePinConfigured
        ? 'configured'
        : 'missing';

  console.log(`Auth Engine Version   : ${String(health.authEngineVersion || 'OUTDATED DEPLOYMENT (pre-2026-04 fix)')}`);
  console.log(`Deployment Commit     : ${String(health.deploymentCommit || 'local / not exposed')}`);
  console.log(`Firebase Connection   : ${firebaseConnected ? 'connected' : 'failed'} (${String(health.storageMode || 'unknown')}, ${String(health.latencyMs ?? '?')}ms)`);
  console.log(`Session Signing Secret: ${sessionSecretConfigured ? 'configured' : 'missing (using fallback if Firebase connected)'}`);
  console.log(`Scrap Route PIN       : ${scrapRoutePinStatus}`);
  console.log(`Requires Bootstrap    : ${String(Boolean(status.requiresBootstrap))}`);
  console.log('=========================================================\n');

  if (!verifyLive) {
    console.log('Read-only probe complete. Pass `--verify-live` to test Main Core Admin unlock,');
    console.log('Settings/Config-Health, Scrap Route PIN verification, and Maker login end-to-end.\n');
    return;
  }

  const adminPassword = await promptHidden('Enter Main Core Admin password (hidden): ');
  const scrapRoutePin = await promptHidden('Enter Scrap Route PIN (hidden): ');
  const makerUsername = (await promptLine('Enter Parivahan Maker username [pscrappers]: ')) || 'pscrappers';
  const makerPassword = await promptHidden('Enter Parivahan Maker password (hidden): ');

  const call = async (
    path: string,
    opts: { method?: string; token?: string; srToken?: string; body?: unknown } = {}
  ) => {
    const headers: Record<string, string> = { 'X-Requested-With': 'XMLHttpRequest' };
    if (opts.body !== undefined) headers['Content-Type'] = 'application/json';
    if (opts.token) headers['Authorization'] = `Bearer ${opts.token}`;
    if (opts.srToken) headers['X-Scrap-Route-Auth'] = opts.srToken;
    const res = await fetch(`${origin}${path}`, {
      method: opts.method ?? 'GET',
      headers,
      body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
    });
    const json = (await res.json()) as Record<string, unknown>;
    return { status: res.status, json };
  };

  // 1. Main Core Admin unlock
  const unlock = await call('/api/auth/admin-unlock', {
    method: 'POST',
    body: { password: adminPassword },
  });
  if (unlock.status !== 200 || typeof unlock.json.token !== 'string') {
    throw new Error(`1. Main Core Admin unlock FAILED (HTTP ${unlock.status}): ${String(unlock.json.error || 'unknown')}`);
  }
  const adminToken = unlock.json.token;
  console.log('[PASSED] 1. Main Core Admin unlock succeeded');

  try {
    // 2. Main Core Admin settings & owner-only config health
    const settingsRes = await call('/api/admin/settings', { token: adminToken });
    if (settingsRes.status !== 200) {
      throw new Error(`2. Main Core Admin /api/admin/settings FAILED (HTTP ${settingsRes.status})`);
    }
    const configHealthRes = await call('/api/admin/config-health', { token: adminToken });
    if (configHealthRes.status !== 200) {
      throw new Error(`2b. /api/admin/config-health FAILED (HTTP ${configHealthRes.status})`);
    }
    const ch = configHealthRes.json as Record<string, unknown>;
    const chObj = ch as Record<string, Record<string, unknown>>;
    console.log('[PASSED] 2. Main Core Admin settings & secret-free /api/admin/config-health opened');
    console.log(`           - Auth Engine Version    : ${String(ch.authEngineVersion || 'missing')}`);
    console.log(`           - Deployment Commit      : ${String(ch.deploymentCommit || 'local / not exposed')}`);
    console.log(`           - Main Core Admin Source : ${String(chObj.mainAdminCredentialSource?.status)} (${String(chObj.mainAdminCredentialSource?.authoritativeSource)})`);
    console.log(`           - Main Core Admin Hash   : ${String(chObj.mainAdminHashFormat?.status)}`);
    console.log(`           - Scrap Route PIN        : ${String(chObj.scrapRoutePin?.status)}`);
    console.log(`           - Session Signing Secret : ${String(chObj.sessionSigningSecret?.status)}`);
    console.log(`           - Firebase Connection    : ${String(chObj.firebaseConnection?.status)}`);

    // Snapshot certificate counts before Maker/Scrap Route checks
    const statsBefore = await call('/api/admin/stats', { token: adminToken });
    const countBefore = Number(statsBefore.json.totalCertificates ?? -1);
    const reservedBefore = Number(statsBefore.json.reservedCertNumbers ?? -1);

    // 3. Scrap Route PIN configuration detected
    if (chObj.scrapRoutePin?.status !== 'configured') {
      throw new Error(`3. Scrap Route PIN configuration NOT ready (${String(chObj.scrapRoutePin?.status)})`);
    }
    console.log('[PASSED] 3. Scrap Route PIN configuration detected on production server');

    // 4 & 5 & 6. Parivahan Maker login + Scrap Route PIN verification + Scrap Route issuance authorization
    const makerLogin = await call('/api/auth/login', {
      method: 'POST',
      body: { username: makerUsername, password: makerPassword },
    });
    if (makerLogin.status !== 200 || typeof makerLogin.json.token !== 'string') {
      throw new Error(`6. Parivahan Maker login FAILED (HTTP ${makerLogin.status}): ${String(makerLogin.json.error || 'unknown')}`);
    }
    const makerToken = makerLogin.json.token;
    console.log('[PASSED] 6. Parivahan Maker login functional');

    try {
      const verifyPin = await call('/api/auth/scrap-route/verify-pin', {
        method: 'POST',
        token: makerToken,
        body: { pin: scrapRoutePin },
      });
      if (verifyPin.status !== 200 || verifyPin.json.authorized !== true || typeof verifyPin.json.scrapRouteToken !== 'string') {
        throw new Error(`4. Scrap Route PIN verification FAILED (HTTP ${verifyPin.status}): ${String(verifyPin.json.error || 'unknown')}`);
      }
      const srToken = verifyPin.json.scrapRouteToken;
      console.log('[PASSED] 4. Scrap Route PIN verification succeeded');

      // Verify Scrap Route issuance is authorized (non-destructive next-numbers check — zero writes!)
      const srNext = await call('/api/certificates/next-numbers?brand=scrap_route', {
        token: makerToken,
        srToken,
      });
      if (srNext.status !== 200 || !String(srNext.json.certificateNumber || '').startsWith('SR/')) {
        throw new Error(`5. Scrap Route issuance authorization check FAILED (HTTP ${srNext.status})`);
      }
      console.log('[PASSED] 5. Scrap Route certificate issuance authorized (SR/YY/R... candidate verified without writing)');

      // 6b. Multi-device independent Maker session verification (Device B login + Device A logout leaves Device B active)
      const deviceBLogin = await call('/api/auth/login', {
        method: 'POST',
        body: { username: makerUsername, password: makerPassword },
      });
      if (deviceBLogin.status !== 200 || typeof deviceBLogin.json.token !== 'string') {
        throw new Error(`6b. Second-device Maker login FAILED (HTTP ${deviceBLogin.status})`);
      }
      const deviceBToken = deviceBLogin.json.token;
      try {
        await call('/api/auth/logout', { method: 'POST', token: makerToken });
        const deviceBStatus = await call('/api/auth/status', { token: deviceBToken });
        const sessionObj = deviceBStatus.json.session as Record<string, unknown> | null;
        if (deviceBStatus.status !== 200 || sessionObj?.role !== 'maker') {
          throw new Error('6b. Logging out Device A unexpectedly invalidated Device B session');
        }
        console.log('[PASSED] 6b. Multi-device independent Maker sessions verified (Device B stayed active after Device A logout)');
      } finally {
        await call('/api/auth/logout', { method: 'POST', token: deviceBToken }).catch(() => undefined);
      }
    } finally {
      await call('/api/auth/logout', { method: 'POST', token: makerToken }).catch(() => undefined);
    }

    // 7. Confirm existing certificates & reserved numbering unchanged
    const statsAfter = await call('/api/admin/stats', { token: adminToken });
    const countAfter = Number(statsAfter.json.totalCertificates ?? -1);
    const reservedAfter = Number(statsAfter.json.reservedCertNumbers ?? -1);
    if (countBefore !== countAfter || reservedBefore !== reservedAfter) {
      throw new Error(
        `7. Count mismatch detected (certs ${countBefore} -> ${countAfter}, reserved ${reservedBefore} -> ${reservedAfter})`
      );
    }
    console.log(`[PASSED] 7. Existing certificates (${countAfter}) and reserved numbers (${reservedAfter}) completely unchanged\n`);
  } finally {
    await call('/api/auth/logout', { method: 'POST', token: adminToken }).catch(() => undefined);
  }
}

async function runLocalFirestoreConfigCheck(options: {
  testAdminPassword: boolean;
  testMakerLogin: boolean;
  clearLockouts: boolean;
}): Promise<void> {
  const projectId = normalizeFirestoreEnvValue(process.env.FIREBASE_PROJECT_ID);
  const databaseId = normalizeFirestoreEnvValue(process.env.FIREBASE_DATABASE_ID) || '(default)';
  const clientEmail = normalizeFirestoreEnvValue(process.env.FIREBASE_CLIENT_EMAIL);
  const rawPrivateKey = process.env.FIREBASE_PRIVATE_KEY?.trim() || '';

  const pinStatus = inspectScrapRoutePinEnv();
  const sessionSecret = getSessionSecretStatus();
  const mainAdminEnvRaw = normalizeEnvSecret(process.env.MAIN_ADMIN_PASSWORD);
  const protectedEnvRaw = normalizeEnvSecret(
    process.env.ADMIN_PROTECTED_PASSWORD || process.env.ADMIN_DELETE_PASSWORD
  );
  const makerUserEnvRaw = (process.env.ADMIN_USERNAME || '').trim();
  const makerPassEnvRaw = normalizeEnvSecret(process.env.ADMIN_PASSWORD);

  let firebaseStatus: 'connected' | 'failed' = 'failed';
  let firebaseDetail = 'Missing FIREBASE_PROJECT_ID, FIREBASE_CLIENT_EMAIL, or FIREBASE_PRIVATE_KEY';
  let certCount: number | null = null;
  let activeLockoutDocs: number | null = null;
  let creds: Awaited<ReturnType<FirestoreRestStore['getCredentials']>> = null;
  let store: FirestoreRestStore | null = null;

  if (projectId && clientEmail && rawPrivateKey) {
    store = new FirestoreRestStore({
      projectId,
      databaseId,
      clientEmail,
      privateKey: normalizePrivateKey(rawPrivateKey),
    });
    const ping = await store.ping();
    if (ping.ok) {
      firebaseStatus = 'connected';
      firebaseDetail = `${projectId}/${databaseId} (${ping.latencyMs}ms)`;
      creds = await store.getCredentials();
      certCount = await store.countCollection('certificates');
      activeLockoutDocs = await store.countCollection('auth_rate_limits');
    } else {
      firebaseDetail = ping.message;
    }
  }

  const makerHashCheck = creds?.makerPasswordHash
    ? validateScryptHashFormat(creds.makerPasswordHash)
    : null;
  const mainHashCheck = creds?.mainAdminPasswordHash
    ? validateScryptHashFormat(creds.mainAdminPasswordHash)
    : null;
  const protHashCheck =
    creds?.protectedPasswordHash || creds?.deletePasswordHash
      ? validateScryptHashFormat(creds.protectedPasswordHash || creds.deletePasswordHash)
      : null;

  console.log('\nParivahan Scrappers — Owner-Only Configuration Health Check');
  console.log('=======================================================================');
  console.log(`Auth Engine Version               : ${AUTH_ENGINE_VERSION}`);
  console.log(
    `Deployment Commit                 : ${process.env.VERCEL_GIT_COMMIT_SHA?.trim().slice(0, 7) || 'local / not set'}`
  );
  console.log(
    `Maker Username (Firestore)        : ${
      creds?.makerUsername ? creds.makerUsername : 'not found in Firestore'
    }`
  );
  console.log(
    `Maker Password Hash Format        : ${
      !makerHashCheck
        ? 'missing'
        : makerHashCheck.valid
          ? 'valid (salted scrypt)'
          : `invalid (${makerHashCheck.reason})`
    }`
  );
  console.log(
    `Main Core Admin Credential Source : ${
      creds?.mainAdminPasswordHash
        ? 'configured (Firestore admins/primary_credentials)'
        : mainAdminEnvRaw
          ? 'configured (env bootstrap pending; Firestore doc absent)'
          : 'missing'
    }`
  );
  console.log(
    `Main Core Admin Hash Format       : ${
      !mainHashCheck
        ? 'missing'
        : mainHashCheck.valid
          ? 'valid (salted scrypt)'
          : `invalid (${mainHashCheck.reason})`
    }`
  );
  console.log(
    `Protected Action Hash Format      : ${
      !protHashCheck
        ? 'missing'
        : protHashCheck.valid
          ? 'valid (salted scrypt)'
          : `invalid (${protHashCheck.reason})`
    }`
  );
  console.log(
    `Stale Env Var Override Warning    : ${
      creds && (mainAdminEnvRaw || protectedEnvRaw || makerUserEnvRaw || makerPassEnvRaw)
        ? 'YES — Vercel auth env vars (ADMIN_USERNAME / ADMIN_PASSWORD / MAIN_ADMIN_PASSWORD) are IGNORED because Firestore admins/primary_credentials is authoritative'
        : 'none'
    }`
  );
  console.log(
    `Scrap Route PIN Configuration     : ${pinStatus.status}${
      pinStatus.source ? ` (${pinStatus.source}, mode=${pinStatus.mode})` : ''
    }${pinStatus.reason ? ` — ${pinStatus.reason}` : ''}`
  );
  console.log(
    `Session Signing Secret            : ${sessionSecret.status}${
      sessionSecret.activeFallback !== 'none' ? ` (fallback=${sessionSecret.activeFallback})` : ''
    }`
  );
  console.log(`Firebase Connection               : ${firebaseStatus} (${firebaseDetail})`);
  if (creds) {
    console.log(`Firestore Session Version         : ${creds.sessionVersion}`);
    console.log(`Firestore Credentials Updated At  : ${creds.updatedAt} (bootstrapped: ${creds.bootstrappedAt})`);
  }
  if (activeLockoutDocs !== null) {
    console.log(`Active Auth Lockout Records       : ${activeLockoutDocs} (collection: auth_rate_limits)`);
  }
  if (certCount !== null) {
    console.log(`Existing Certificates (Read-Only) : ${certCount} (untouched)`);
  }
  console.log('=======================================================================\n');

  if (options.testMakerLogin) {
    const candidateUser = (await promptLine('Enter Maker username to check [pscrappers]: ')) || 'pscrappers';
    const candidatePass = await promptHidden('Enter Maker password for read-only match check (hidden): ');
    if (creds) {
      const userMatches =
        creds.makerUsername.trim().toLowerCase() === candidateUser.trim().toLowerCase();
      const passMatches = creds.makerPasswordHash
        ? verifyPassword(candidatePass, creds.makerPasswordHash)
        : false;
      console.log(
        `Firestore Maker Username match (${creds.makerUsername}) : ${userMatches ? 'MATCH' : 'DOES NOT MATCH'}`
      );
      console.log(
        `Firestore Maker Password Hash match                     : ${passMatches ? 'MATCH' : 'DOES NOT MATCH'}`
      );
    } else {
      console.log('Firestore admins/primary_credentials : NOT FOUND');
    }
    if (makerUserEnvRaw || makerPassEnvRaw) {
      const envPassMatches = makerPassEnvRaw
        ? makerPassEnvRaw.startsWith('scrypt$')
          ? verifyPassword(candidatePass, makerPassEnvRaw)
          : timingSafeStringEqual(candidatePass, makerPassEnvRaw)
        : false;
      console.log(
        `Local ADMIN_USERNAME env var (ignored if Firestore exists) : ${makerUserEnvRaw || '(not set)'}`
      );
      console.log(
        `Local ADMIN_PASSWORD env var match (ignored if Firestore)  : ${makerPassEnvRaw ? (envPassMatches ? 'MATCH' : 'DOES NOT MATCH') : 'not set'}`
      );
    }
    console.log('\nRead-only Maker check complete. Zero database records or credentials were modified.\n');
  }

  if (options.testAdminPassword) {
    const candidate = await promptHidden('Enter intended Main Core Admin password for read-only match check (hidden): ');
    if (creds?.mainAdminPasswordHash) {
      const matchesFirestore = verifyPassword(candidate, creds.mainAdminPasswordHash);
      console.log(
        `Firestore admins/primary_credentials.mainAdminPasswordHash match : ${matchesFirestore ? 'MATCH' : 'DOES NOT MATCH'}`
      );
    } else {
      console.log('Firestore admins/primary_credentials.mainAdminPasswordHash match : N/A (document not found)');
    }
    if (mainAdminEnvRaw) {
      const matchesEnv = mainAdminEnvRaw.startsWith('scrypt$')
        ? verifyPassword(candidate, mainAdminEnvRaw)
        : timingSafeStringEqual(candidate, mainAdminEnvRaw);
      console.log(
        `Local MAIN_ADMIN_PASSWORD env var match (ignored if Firestore exists): ${matchesEnv ? 'MATCH' : 'DOES NOT MATCH'}`
      );
    }
    console.log('\nRead-only check complete. Zero database records or credentials were modified.\n');
  }

  if (options.clearLockouts) {
    if (!store || firebaseStatus !== 'connected') {
      throw new Error('Cannot clear lockouts: Firestore is not connected in this environment.');
    }
    const beforeCerts = certCount ?? (await store.countCollection('certificates'));
    const cleared = await store.clearAuthRateLimits();
    const afterCerts = await store.countCollection('certificates');
    if (beforeCerts !== afterCerts) {
      throw new Error(`Unexpected certificate count change (${beforeCerts} -> ${afterCerts})`);
    }
    console.log(
      `[OK] Safely cleared ${cleared} temporary lockout record(s) from auth_rate_limits. Passwords and all ${afterCerts} certificates remain untouched.\n`
    );
  }
}

async function main(): Promise<void> {
  const liveUrl = getArgValue('--url');
  const verifyLive = process.argv.includes('--verify-live');
  const testAdminPassword = process.argv.includes('--test-admin-password');
  const testMakerLogin = process.argv.includes('--test-maker-login');
  const clearLockouts = process.argv.includes('--clear-lockouts');

  if (liveUrl) {
    await runLiveUrlChecks(liveUrl, verifyLive);
    return;
  }

  await runLocalFirestoreConfigCheck({ testAdminPassword, testMakerLogin, clearLockouts });
}

main().catch((err) => {
  console.error('\n[FAILED] Configuration check error:');
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});
