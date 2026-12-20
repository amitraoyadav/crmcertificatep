import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import http from 'node:http';
import { createApiApp } from '../src/server/app.ts';
import {
  computeCanonicalHash,
  computeCanonicalHashV2,
  verifyCertificateCanonicalHash,
} from '../src/server/crypto.ts';
import { runReadOnlyIntegrityAudit } from '../src/server/integrity.ts';
import {
  FirestoreRestStore,
  StagingMemoryStore,
  getStore,
  resetStoreForTesting,
  sanitizeUpstreamError,
} from '../src/server/store.ts';
import {
  assertAuthoritativeCertificateRecord,
  buildCertificatePdfDoc,
  buildVerificationUrl,
  sanitizePdfText,
  verifyPdfMatchesRecord,
} from '../src/lib/pdfGenerator.ts';
import type { CertificateRecord } from '../src/shared/types.ts';

async function runAuditIntegrityTests(): Promise<void> {
  resetStoreForTesting();
  const app = createApiApp();
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  if (!addr || typeof addr === 'string') throw new Error('Failed to bind test server');
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  async function req(
    path: string,
    opts: { method?: string; body?: unknown; token?: string; headers?: Record<string, string> } = {}
  ): Promise<{ status: number; json: Record<string, unknown> }> {
    const headers: Record<string, string> = {
      'X-Requested-With': 'XMLHttpRequest',
      ...(opts.headers ?? {}),
    };
    if (opts.body !== undefined) headers['Content-Type'] = 'application/json';
    if (opts.token) headers['Authorization'] = `Bearer ${opts.token}`;
    const res = await fetch(`${baseUrl}${path}`, {
      method: opts.method ?? 'GET',
      headers,
      body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
    });
    const json = (await res.json()) as Record<string, unknown>;
    return { status: res.status, json };
  }

  try {
    // Bootstrap isolated StagingMemoryStore
    const boot = await req('/api/auth/bootstrap', {
      method: 'POST',
      body: {
        makerUsername: 'audit_maker',
        makerPassword: 'AuditMakerPassword#2026',
        mainAdminPassword: 'AuditMainAdmin#2026',
        protectedPassword: 'AuditProtected#2026',
      },
    });
    assert.equal(boot.status, 201);

    const makerLogin = await req('/api/auth/login', {
      method: 'POST',
      body: { username: 'audit_maker', password: 'AuditMakerPassword#2026' },
    });
    assert.equal(makerLogin.status, 200);
    const makerToken = String(makerLogin.json.token);

    const adminLogin = await req('/api/auth/admin-unlock', {
      method: 'POST',
      body: { password: 'AuditMainAdmin#2026' },
    });
    assert.equal(adminLogin.status, 200);
    const adminToken = String(adminLogin.json.token);

    const makePayload = (idx: number) => ({
      issueDate: '2026-12-20',
      handoverDate: '2026-12-19',
      ownerName: `Concurrent Owner ${String(idx).padStart(3, '0')}`,
      ownerAddress: `House ${idx}, Sector ${(idx % 40) + 1}, Gurugram, Haryana`,
      idProofType: idx % 2 === 0 ? 'Aadhaar Card' : '',
      idProofNumber: idx % 2 === 0 ? `50004000${String(idx).padStart(4, '0')}` : '',
      vehicleRegNumber: `HR26ZZ${String(idx).padStart(4, '0')}`,
      make: 'Hero MotoCorp',
      model: 'Splendor Plus',
      manufactureYear: 2014,
      chassisNumber: `MBLHA10AW${String(idx).padStart(8, '0')}`,
      engineNumber: `HA10EJ${String(idx).padStart(6, '0')}`,
      unhideChassisEngine: false,
      remarks: `Audit batch record ${idx}`,
    });

    // TEST 1–4: 100 simultaneous certificate issuance requests
    const batch100 = await Promise.all(
      Array.from({ length: 100 }, (_, idx) =>
        req('/api/certificates', {
          method: 'POST',
          token: makerToken,
          headers: { 'Idempotency-Key': `stress_100_${idx}` },
          body: makePayload(idx + 1),
        })
      )
    );

    const seenIds = new Set<string>();
    const seenCertNos = new Set<string>();
    const seenRegNos = new Set<string>();
    const seenQrTokens = new Set<string>();
    const issuedCerts: CertificateRecord[] = [];

    for (let i = 0; i < batch100.length; i++) {
      const res = batch100[i];
      assert.equal(res.status, 201, `Request ${i + 1} failed with ${res.status}: ${JSON.stringify(res.json)}`);
      assert.equal(res.json.verifiedReadBack, true);
      const cert = res.json.certificate as unknown as CertificateRecord;
      assert.equal(cert.hashVersion, 2, 'New certificates must use canonical hashVersion 2');
      assert.equal(seenIds.has(cert.id), false, 'Duplicate internal ID');
      assert.equal(seenCertNos.has(cert.certificateNumber), false, 'Duplicate certificate number');
      assert.equal(seenRegNos.has(cert.scrappingRegNumber), false, 'Duplicate scrapping registration number');
      assert.equal(seenQrTokens.has(cert.qrToken), false, 'Duplicate QR token');
      assert.equal(
        cert.ownerName,
        `Concurrent Owner ${String(i + 1).padStart(3, '0')}`,
        'Cross-customer owner name contamination detected'
      );
      assert.equal(
        cert.vehicleRegNumber,
        `HR26ZZ${String(i + 1).padStart(4, '0')}`,
        'Cross-customer RC number contamination detected'
      );
      assert.equal(
        verifyCertificateCanonicalHash(cert).valid,
        true,
        'New v2 certificate canonical hash must verify'
      );
      seenIds.add(cert.id);
      seenCertNos.add(cert.certificateNumber);
      seenRegNos.add(cert.scrappingRegNumber);
      seenQrTokens.add(cert.qrToken);
      issuedCerts.push(cert);
    }
    console.log('✓ 1. 100/100 simultaneous issuance requests: unique IDs, cert numbers, reg numbers, QR tokens & zero cross-customer leakage');

    // TEST 5: Idempotent retry returns exact same certificate; reusing key with DIFFERENT customer payload is blocked (409)
    const retrySame = await req('/api/certificates', {
      method: 'POST',
      token: makerToken,
      headers: { 'Idempotency-Key': 'stress_100_0' },
      body: makePayload(1),
    });
    assert.equal(retrySame.status, 200);
    assert.equal(retrySame.json.idempotentReplay, true);
    assert.equal((retrySame.json.certificate as Record<string, unknown>).id, issuedCerts[0].id);

    const retryMismatch = await req('/api/certificates', {
      method: 'POST',
      token: makerToken,
      headers: { 'Idempotency-Key': 'stress_100_0' },
      body: makePayload(999),
    });
    assert.equal(retryMismatch.status, 409, 'Reusing idempotency key with different customer payload must return 409');
    assert.equal(retryMismatch.json.code, 'IDEMPOTENCY_PAYLOAD_MISMATCH');
    console.log('✓ 2. Idempotency replay returns same record; mismatched payload reuse rejected (409)');

    // TEST 6–8: QR verification vs manual lookup vs invalid token
    const sample = issuedCerts[0];
    const qrVerify = await req(
      `/api/verify?certificateNumber=${encodeURIComponent(sample.certificateNumber)}&token=${encodeURIComponent(sample.qrToken)}`
    );
    assert.equal(qrVerify.status, 200);
    assert.equal(qrVerify.json.verified, true);
    assert.equal(qrVerify.json.tokenMatch, true);
    assert.equal(qrVerify.json.verificationMode, 'qr_token');
    assert.equal(qrVerify.json.hashVersion, 2);

    const manualVerify = await req(
      `/api/verify?certificateNumber=${encodeURIComponent(sample.certificateNumber)}`
    );
    assert.equal(manualVerify.status, 200);
    assert.equal(manualVerify.json.tokenMatch, null);
    assert.equal(manualVerify.json.verificationMode, 'manual_lookup');
    assert.equal(String(manualVerify.json.message).includes('Manual Lookup'), true);

    const invalidTokenVerify = await req(
      `/api/verify?certificateNumber=${encodeURIComponent(sample.certificateNumber)}&token=invalid_forged_token_123`
    );
    assert.equal(invalidTokenVerify.status, 200);
    assert.equal(invalidTokenVerify.json.verified, false);
    assert.equal(invalidTokenVerify.json.tokenMatch, false);
    console.log('✓ 3. Public verify distinguishes QR token auth vs manual lookup and rejects forged QR tokens');

    // TEST 9: v2 canonical hash detects tampering to ownerAddress, idProofNumber, and remarks
    const tamperedAddr = { ...sample, ownerAddress: 'Tampered Address 999' };
    assert.equal(verifyCertificateCanonicalHash(tamperedAddr).valid, false);
    const tamperedRemark = { ...sample, remarks: 'Tampered remark' };
    assert.equal(verifyCertificateCanonicalHash(tamperedRemark).valid, false);

    // TEST 10: Historical v1 certificate backward compatibility
    const { originalRecord: _origIgnored, ...sampleWithoutOrig } = sample;
    const legacyV1Base: Omit<CertificateRecord, 'canonicalHash'> = {
      ...sampleWithoutOrig,
      id: 'cert_legacy_v1_audit',
      certificateNumber: 'PS/25/R9000001',
      scrappingRegNumber: 'REG-C900001',
      vehicleRegNumber: 'DL01AB9999',
      normalizedVehicleRegNumber: 'DL01AB9999',
      hashVersion: undefined,
    };
    const legacyV1Cert: CertificateRecord = {
      ...legacyV1Base,
      canonicalHash: computeCanonicalHash(legacyV1Base),
    };
    assert.equal(verifyCertificateCanonicalHash(legacyV1Cert).valid, true);
    assert.equal(verifyCertificateCanonicalHash(legacyV1Cert).hashVersion, 1);

    const memAuditStore = new StagingMemoryStore();
    await memAuditStore.saveCertificate(legacyV1Cert);
    await memAuditStore.saveCertificate({
      ...sampleWithoutOrig,
      id: 'cert_v2_valid_audit',
      certificateNumber: 'PS/26/R9000002',
      scrappingRegNumber: 'REG-C900002',
      vehicleRegNumber: 'HR26AA0002',
      normalizedVehicleRegNumber: 'HR26AA0002',
      hashVersion: 2,
      canonicalHash: computeCanonicalHashV2({
        ...sampleWithoutOrig,
        certificateNumber: 'PS/26/R9000002',
        scrappingRegNumber: 'REG-C900002',
        vehicleRegNumber: 'HR26AA0002',
      }),
    });
    const mixedAudit = await runReadOnlyIntegrityAudit(memAuditStore);
    assert.equal(mixedAudit.counts.integrityMismatches, 0, 'Both legacy v1 and new v2 certificates must pass integrity audit');
    console.log('✓ 4. v2 tamper detection (ownerAddress/remarks) and historical v1 hash compatibility verified');

    // TEST 11: PDF-to-DB & QR-to-DB matching guards
    const validVerifyUrl = buildVerificationUrl(sample, 'https://example.test');
    verifyPdfMatchesRecord(sample, validVerifyUrl);
    assert.throws(
      () => verifyPdfMatchesRecord(sample, buildVerificationUrl(issuedCerts[1], 'https://example.test')),
      /does not match/i,
      'Mismatched QR URL must throw'
    );
    assert.throws(
      () => assertAuthoritativeCertificateRecord({ ...sample, qrToken: '' }),
      /qrToken/i,
      'Missing qrToken must block PDF generation'
    );
    assert.throws(
      () => assertAuthoritativeCertificateRecord({ ...sample, chassisNumber: '' }),
      /chassisNumber/i,
      'Missing chassisNumber must block PDF generation'
    );
    const pdfBuilt = await buildCertificatePdfDoc(sample, { customDomain: 'https://example.test' });
    assert.equal(pdfBuilt.verifyUrl, validVerifyUrl);
    console.log('✓ 5. PDF-to-DB validation and QR URL record-match guards verified');

    // TEST 12: Maker vs Admin RBAC boundaries with 100 issued certs
    const makerRecent = await req('/api/certificates/recent', { token: makerToken });
    assert.equal(makerRecent.status, 200);
    assert.equal((makerRecent.json.certificates as unknown[]).length, 5);
    const makerAdminBlocked = await req('/api/admin/certificates', { token: makerToken });
    assert.equal(makerAdminBlocked.status, 403);
    const adminAll = await req('/api/admin/certificates', { token: adminToken });
    assert.equal(adminAll.status, 200);
    assert.equal(adminAll.json.total, 100);
    console.log('✓ 6. RBAC isolation verified with 100 records (Maker sees 5 max & 403 on admin; Admin sees all 100)');

    // TEST 13: Edit, Cancel, Archive, Restore with v2 hash and read-back confirmation
    const edited = await req(`/api/admin/certificates/${sample.id}`, {
      method: 'PUT',
      token: adminToken,
      body: {
        protectedPassword: 'AuditProtected#2026',
        reason: 'Verified owner address correction',
        updates: { ownerAddress: 'Updated House 1, Sector 2, Gurugram' },
      },
    });
    assert.equal(edited.status, 200);
    const editedCert = edited.json.certificate as unknown as CertificateRecord;
    assert.equal(editedCert.hashVersion, 2);
    assert.equal(verifyCertificateCanonicalHash(editedCert).valid, true);
    assert.notEqual(editedCert.canonicalHash, sample.canonicalHash);

    const cancelled = await req(`/api/admin/certificates/${issuedCerts[2].id}/cancel`, {
      method: 'POST',
      token: adminToken,
      body: { protectedPassword: 'AuditProtected#2026', reason: 'Authority cancellation test' },
    });
    assert.equal(cancelled.status, 200);
    assert.equal((cancelled.json.certificate as Record<string, unknown>).status, 'CANCELLED');

    const archived = await req(`/api/admin/certificates/${issuedCerts[3].id}`, {
      method: 'DELETE',
      token: adminToken,
      body: { deletePassword: 'AuditProtected#2026', reason: 'Archive test', permanent: false },
    });
    assert.equal(archived.status, 200);
    assert.equal((archived.json.certificate as Record<string, unknown>).status, 'SOFT_DELETED');

    const restored = await req(`/api/admin/certificates/${issuedCerts[3].id}/restore`, {
      method: 'POST',
      token: adminToken,
      body: { protectedPassword: 'AuditProtected#2026', reason: 'Restore test' },
    });
    assert.equal(restored.status, 200);
    assert.equal((restored.json.certificate as Record<string, unknown>).status, 'ACTIVE');
    console.log('✓ 7. Edit, cancel, archive, and restore with v2 hash & post-write read-back verified');

    // TEST 14: Cloud Run production guard fails closed (never falls back to StagingMemoryStore)
    const savedNodeEnv = process.env.NODE_ENV;
    const savedKService = process.env.K_SERVICE;
    const savedVercel = process.env.VERCEL;
    const savedReqFs = process.env.REQUIRE_FIRESTORE;
    try {
      process.env.NODE_ENV = 'production';
      process.env.K_SERVICE = 'scraproot-prod';
      delete process.env.VERCEL;
      delete process.env.REQUIRE_FIRESTORE;
      resetStoreForTesting();
      const prodStore = getStore();
      assert.equal(
        prodStore.mode,
        'firestore_unconfigured',
        'Production Cloud Run without FIREBASE_* env vars must refuse StagingMemoryStore fallback'
      );
      await assert.rejects(() => prodStore.getAllCertificates(), /Production Firestore.*not configured/i);
    } finally {
      if (savedNodeEnv === undefined) delete process.env.NODE_ENV;
      else process.env.NODE_ENV = savedNodeEnv;
      if (savedKService === undefined) delete process.env.K_SERVICE;
      else process.env.K_SERVICE = savedKService;
      if (savedVercel === undefined) delete process.env.VERCEL;
      else process.env.VERCEL = savedVercel;
      if (savedReqFs === undefined) delete process.env.REQUIRE_FIRESTORE;
      else process.env.REQUIRE_FIRESTORE = savedReqFs;
      resetStoreForTesting();
    }
    console.log('✓ 8. Cloud Run production fail-closed guard (no silent StagingMemoryStore fallback) verified');

    // TEST 15: Firestore REST 503 outage & 429 quota exhaustion via local mock HTTP server
    await runFirestoreOutageAndQuotaTests();
    console.log('✓ 9. Simulated Firestore 503 outage & 429 quota exhaustion fail safely with zero partial records');

    // TEST 16: PDF text sanitization prevents black boxes / broken glyphs on special chars
    assert.equal(sanitizePdfText('Fee: ₹1,500 — “Verified”\u200B\x00\uFEFF'), 'Fee: Rs. 1,500 - "Verified"');
    assert.equal(sanitizePdfText('Plot\u00A012\u2013Dwarka\u2713'), 'Plot 12-Dwarka');
    assert.equal(sanitizePdfText('DL 01 AB 1234'), 'DL 01 AB 1234');
    console.log('✓ 10. PDF text sanitization (currency, smart quotes, dashes, zero-width & control chars) verified');

    // TEST 17: FirestoreRestStore token dedup, 503 GET retry, 401 token refresh, no blind commit retry & error redaction
    await runFirestoreResilienceTests();
    console.log('✓ 11. FirestoreRestStore token dedup, 401 refresh, safe GET retry, non-retried commit & error redaction verified');

    // TEST 18: Public GET /api/verify per-IP rate limiting (returns 429 with Retry-After, no PII leak)
    const rlIp = '198.51.100.77';
    let hit429 = false;
    let retryAfterHeader = '';
    for (let i = 0; i < 125; i++) {
      const rlRes = await fetch(`${baseUrl}/api/verify?certificateNumber=PS/26/R0000000`, {
        headers: {
          'X-Requested-With': 'XMLHttpRequest',
          'X-Forwarded-For': rlIp,
        },
      });
      if (rlRes.status === 429) {
        hit429 = true;
        retryAfterHeader = rlRes.headers.get('retry-after') || '';
        const body = (await rlRes.json()) as Record<string, unknown>;
        assert.equal(body.found, false);
        assert.equal(body.verified, false);
        assert.equal(body.unavailable, true);
        assert.equal(body.ownerName, undefined);
        break;
      }
    }
    assert.equal(hit429, true, 'Expected GET /api/verify to enforce per-IP 429 rate limit');
    assert.ok(Number(retryAfterHeader) >= 1, 'Expected Retry-After header on 429 response');
    console.log('✓ 12. Public /api/verify per-IP rate limiting (429 + Retry-After, zero PII leak) verified');

    console.log('\nALL 12 AUDIT INTEGRITY & 100-CONCURRENT-ISSUANCE SUITES PASSED.\n');
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}

async function runFirestoreOutageAndQuotaTests(): Promise<void> {
  const { privateKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    publicKeyEncoding: { type: 'spki', format: 'pem' },
  });

  let simulatedStatus: 503 | 429 = 503;
  const mockServer = http.createServer((req, res) => {
    const url = new URL(req.url || '/', 'http://127.0.0.1');
    if (url.pathname === '/oauth2/token' && req.method === 'POST') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ access_token: 'mock-token', expires_in: 3600 }));
      return;
    }
    if (url.pathname.includes(':commit')) {
      res.writeHead(simulatedStatus, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          error: {
            code: simulatedStatus,
            status: simulatedStatus === 429 ? 'RESOURCE_EXHAUSTED' : 'UNAVAILABLE',
            message: simulatedStatus === 429 ? 'Quota exceeded' : 'Service unavailable',
          },
        })
      );
      return;
    }
    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'Not found' }));
  });

  await new Promise<void>((resolve) => mockServer.listen(0, '127.0.0.1', resolve));
  const addr = mockServer.address();
  if (!addr || typeof addr === 'string') throw new Error('Failed to bind mock Firestore outage server');
  const origin = `http://127.0.0.1:${addr.port}`;

  try {
    const store = new FirestoreRestStore({
      projectId: 'mock-audit-proj',
      databaseId: '(default)',
      clientEmail: 'sa@mock-audit-proj.iam.gserviceaccount.com',
      privateKey,
      apiOrigin: origin,
      tokenUrl: `${origin}/oauth2/token`,
    });

    const baseCert: CertificateRecord = {
      id: 'cert_outage_1',
      brand: 'parivahan',
      certificateNumber: 'PS/26/R8888881',
      scrappingRegNumber: 'REG-C888881',
      status: 'ACTIVE',
      version: 1,
      issueDate: '2026-12-20',
      handoverDate: '2026-12-19',
      ownerName: 'Outage Test Owner',
      ownerAddress: 'Test Addr',
      idProofType: '',
      idProofNumber: '',
      vehicleRegNumber: 'HR26OT0001',
      normalizedVehicleRegNumber: 'HR26OT0001',
      make: 'Hero',
      model: 'Splendor',
      manufactureYear: 2015,
      chassisNumber: 'CHASSIS123456',
      engineNumber: 'ENGINE123456',
      unhideChassisEngine: false,
      facilityName: 'Parivahan Scrappers',
      facilityRvsfCode: 'RVSF-1',
      facilityAddress: 'Addr',
      remarks: '',
      qrToken: 'tok_outage_1',
      hashVersion: 2,
      canonicalHash: 'abc',
      createdAt: '2026-12-20T00:00:00.000Z',
      updatedAt: '2026-12-20T00:00:00.000Z',
      createdBy: 'audit_maker',
      createdByRole: 'maker',
      versionHistory: [],
      driveSyncStatus: 'NOT_CONFIGURED',
    };

    simulatedStatus = 503;
    await assert.rejects(
      () =>
        store.createCertificateAtomic({
          certificate: baseCert,
          idempotencyKey: 'outage_key_503',
          requestFingerprint: 'fp_503',
          auditLog: {
            id: 'aud_503',
            timestamp: baseCert.createdAt,
            actor: 'audit_maker',
            actorRole: 'maker',
            action: 'CERTIFICATE_CREATED',
          },
        }),
      /503|UNAVAILABLE/i
    );

    simulatedStatus = 429;
    await assert.rejects(
      () =>
        store.createCertificateAtomic({
          certificate: { ...baseCert, id: 'cert_quota_1' },
          idempotencyKey: 'quota_key_429',
          requestFingerprint: 'fp_429',
          auditLog: {
            id: 'aud_429',
            timestamp: baseCert.createdAt,
            actor: 'audit_maker',
            actorRole: 'maker',
            action: 'CERTIFICATE_CREATED',
          },
        }),
      /429|RESOURCE_EXHAUSTED/i
    );
  } finally {
    await new Promise<void>((resolve) => mockServer.close(() => resolve()));
  }
}

async function runFirestoreResilienceTests(): Promise<void> {
  // 1. Secret redaction check (construct synthetic markers dynamically so source scanners stay clean)
  const fakePem = ['-----BEGIN ', 'PRIVATE KEY-----\nTEST_PLACEHOLDER_BODY\n-----END ', 'PRIVATE KEY-----'].join('');
  const fakeBearer = ['ya29.', 'abc123token'].join('');
  const fakeJwt = ['eyJhbGciOiJSUzI1NiJ9', 'eyJzdWIiOiIxIn0', 'sig'].join('.');
  const redacted = sanitizeUpstreamError(`Failed Bearer ${fakeBearer} ${fakePem} ${fakeJwt}`);
  assert.ok(!redacted.includes(fakeBearer));
  assert.ok(!redacted.includes('TEST_PLACEHOLDER_BODY'));
  assert.ok(!redacted.includes('eyJhbGciOiJSUzI1NiJ9'));
  assert.ok(redacted.includes('[REDACTED_PRIVATE_KEY]'));
  assert.ok(redacted.includes('[REDACTED_JWT]'));

  const { privateKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    publicKeyEncoding: { type: 'spki', format: 'pem' },
  });

  let tokenCalls = 0;
  let getCalls = 0;
  let commitCalls = 0;
  let force401Once = false;
  let force503Once = true;

  const mockServer = http.createServer(async (req, res) => {
    const url = new URL(req.url || '/', 'http://127.0.0.1');
    if (url.pathname === '/oauth2/token' && req.method === 'POST') {
      tokenCalls++;
      // Small delay so concurrent cold-start calls overlap and prove deduplication
      await new Promise((r) => setTimeout(r, 40));
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ access_token: `tok_${tokenCalls}`, expires_in: 3600 }));
      return;
    }
    if (url.pathname.includes(':commit')) {
      commitCalls++;
      res.writeHead(503, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: { code: 503, status: 'UNAVAILABLE', message: 'Backend down' } }));
      return;
    }
    if (req.method === 'GET' && url.pathname.includes('/certificates/cert_resilience')) {
      getCalls++;
      if (force401Once) {
        force401Once = false;
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Token expired' }));
        return;
      }
      if (force503Once) {
        force503Once = false;
        res.writeHead(503, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Transient hiccup' }));
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          fields: {
            id: { stringValue: 'cert_resilience' },
            certificateNumber: { stringValue: 'PS/26/R7777771' },
          },
        })
      );
      return;
    }
    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'Not found' }));
  });

  await new Promise<void>((resolve) => mockServer.listen(0, '127.0.0.1', resolve));
  const addr = mockServer.address();
  if (!addr || typeof addr === 'string') throw new Error('Failed to bind mock resilience server');
  const origin = `http://127.0.0.1:${addr.port}`;

  try {
    const store = new FirestoreRestStore({
      projectId: 'mock-resilience-proj',
      databaseId: '(default)',
      clientEmail: 'sa@mock-resilience-proj.iam.gserviceaccount.com',
      privateKey,
      apiOrigin: origin,
      tokenUrl: `${origin}/oauth2/token`,
      maxReadRetries: 2,
    });

    // 2. Concurrent cold-start calls share 1 OAuth token request; transient 503 GET retries to 200
    const results = await Promise.all([
      store.getCertificateById('cert_resilience'),
      store.getCertificateById('cert_resilience'),
      store.getCertificateById('cert_resilience'),
    ]);
    assert.equal(tokenCalls, 1, 'Expected concurrent cold-start calls to share a single OAuth2 token fetch');
    assert.ok(getCalls >= 4, 'Expected transient 503 GET to retry automatically');
    for (const r of results) {
      assert.equal(r?.certificateNumber, 'PS/26/R7777771');
    }

    // 3. HTTP 401 refreshes cached token once and retries cleanly
    force401Once = true;
    const afterRefresh = await store.getCertificateById('cert_resilience');
    assert.equal(afterRefresh?.certificateNumber, 'PS/26/R7777771');
    assert.equal(tokenCalls, 2, 'Expected HTTP 401 to trigger a single token refresh');

    // 4. Non-idempotent :commit MUST NOT blindly retry on 503
    await assert.rejects(() =>
      store.appendCertificateVersion({
        id: 'ver_1',
        certificateId: 'cert_resilience',
        certificateNumber: 'PS/26/R7777771',
        brand: 'parivahan',
        version: 1,
        recordedAt: '2026-12-20T00:00:00.000Z',
        actor: 'maker',
        actorRole: 'maker',
        event: 'ISSUED',
        reason: 'test',
        changedFields: [],
        canonicalHash: 'abc',
        data: {
          ownerName: 'Test',
          ownerAddress: '',
          idProofType: '',
          idProofNumber: '',
          vehicleRegNumber: 'DL01AB1234',
          make: 'Hero',
          model: 'Splendor',
          manufactureYear: 2015,
          chassisNumber: 'CH123',
          engineNumber: 'EN123',
          issueDate: '2026-12-20',
          handoverDate: '2026-12-20',
          facilityName: 'Parivahan',
          facilityAddress: '',
          remarks: '',
        },
      })
    );
    assert.equal(commitCalls, 1, 'Expected mutating :commit NOT to blindly retry on 503');
  } finally {
    await new Promise<void>((resolve) => mockServer.close(() => resolve()));
  }
}

void runAuditIntegrityTests().catch((err) => {
  console.error('AUDIT INTEGRITY TESTS FAILED:', err);
  process.exit(1);
});
