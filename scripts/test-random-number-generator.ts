import assert from 'node:assert/strict';
import http from 'node:http';
import crypto from 'node:crypto';
import type { AddressInfo } from 'node:net';
import { createApiApp } from '../src/server/app.ts';
import { createNumberReservationLedger } from '../src/server/numberGenerator.ts';
import { getStore, resetStoreForTesting } from '../src/server/store.ts';
import { computeCanonicalHashV2, generateQrToken } from '../src/server/crypto.ts';
import type { CertificateRecord } from '../src/shared/types.ts';

process.env.ALLOW_IN_MEMORY_FALLBACK = 'true';
process.env.ADMIN_SESSION_SECRET = crypto.randomBytes(32).toString('hex');
process.env.ADMIN_USERNAME = 'maker-test';
process.env.ADMIN_PASSWORD = 'MakerTestPassword!123';
process.env.MAIN_ADMIN_PASSWORD = 'MainAdminPassword!123';
process.env.PROTECTED_ACTION_PASSWORD = 'ProtectedPassword!123';
process.env.SCRAP_ROUTE_PIN = '654321';

function percentile(sorted: number[], p: number): number {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.ceil((p / 100) * sorted.length) - 1);
  return sorted[idx];
}

async function run() {
  resetStoreForTesting();
  const store = getStore();
  const app = createApiApp();
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    const login = async (username: string, password: string): Promise<string> => {
      const res = await fetch(`${baseUrl}/api/auth/login`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Requested-With': 'XMLHttpRequest',
        },
        body: JSON.stringify({ username, password }),
      });
      assert.equal(res.status, 200, `Login failed for ${username}: ${res.status}`);
      const setCookie = res.headers.get('set-cookie') || '';
      const pair = setCookie.split(';')[0];
      assert.ok(pair.startsWith('ps_session='), 'Expected ps_session cookie');
      return pair;
    };

    const reqNext = async (
      cookie: string,
      qs = '?issueDate=2026-12-24'
    ): Promise<{ status: number; body: Record<string, unknown>; cacheControl: string | null; ms: number }> => {
      const t0 = performance.now();
      const res = await fetch(`${baseUrl}/api/certificates/next-numbers${qs}`, {
        headers: { Cookie: cookie, 'X-Requested-With': 'XMLHttpRequest' },
      });
      const ms = performance.now() - t0;
      const body = (await res.json()) as Record<string, unknown>;
      return { status: res.status, body, cacheControl: res.headers.get('cache-control'), ms };
    };

    const loginAdmin = async (password: string): Promise<string> => {
      const res = await fetch(`${baseUrl}/api/auth/admin-unlock`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Requested-With': 'XMLHttpRequest',
        },
        body: JSON.stringify({ password }),
      });
      assert.equal(res.status, 200, `Admin unlock failed: ${res.status}`);
      const setCookie = res.headers.get('set-cookie') || '';
      const pair = setCookie.split(';')[0];
      assert.ok(pair.startsWith('ps_session='), 'Expected ps_session cookie for main_admin');
      return pair;
    };

    const makerCookieA = await login('maker-test', 'MakerTestPassword!123');
    const makerCookieB = await login('maker-test', 'MakerTestPassword!123');
    const adminCookie = await loginAdmin('MainAdminPassword!123');

    // 1. Verify unauthenticated access is blocked (401)
    const unauth = await fetch(`${baseUrl}/api/certificates/next-numbers`);
    assert.equal(unauth.status, 401, 'Unauthenticated next-numbers must return 401');

    // 2. 100 simultaneous generation requests (zero duplicates, format check, no-store, latency)
    const reservedBefore = await store.getReservedCounts();
    const cookiesPool = Array.from({ length: 100 }, (_, i) =>
      i % 2 === 0 ? makerCookieA : makerCookieB
    );
    const results100 = await Promise.all(
      cookiesPool.map((c) => reqNext(c, '?issueDate=2026-12-24'))
    );
    const certSet = new Set<string>();
    const regSet = new Set<string>();
    const latencies: number[] = [];
    for (const r of results100) {
      assert.equal(r.status, 200, `Expected 200, got ${r.status}: ${JSON.stringify(r.body)}`);
      assert.match(String(r.cacheControl), /no-store/i, 'Expected Cache-Control: no-store');
      const certNo = String(r.body.certificateNumber);
      const regNo = String(r.body.scrappingRegNumber);
      assert.match(certNo, /^PS\/26\/R\d{7}$/, `Invalid cert format: ${certNo}`);
      assert.match(regNo, /^REG-C\d{6}$/, `Invalid reg format: ${regNo}`);
      assert.equal(r.body.generationMode, 'csprng_unique');
      assert.ok(typeof r.body.reservedUntil === 'string');
      assert.equal(certSet.has(certNo), false, `Duplicate cert generated: ${certNo}`);
      assert.equal(regSet.has(regNo), false, `Duplicate reg generated: ${regNo}`);
      certSet.add(certNo);
      regSet.add(regNo);
      latencies.push(r.ms);
    }
    latencies.sort((a, b) => a - b);
    const reservedAfter = await store.getReservedCounts();
    assert.equal(reservedAfter.certCount, reservedBefore.certCount, 'Preview must NOT write into reserved_certificate_numbers');
    assert.equal(reservedAfter.regCount, reservedBefore.regCount, 'Preview must NOT write into reserved_scrapping_numbers');
    console.log(
      `✓ 1. 100 simultaneous requests: 100 unique cert/reg pairs, 0 DB ledger side-effects (p50=${percentile(latencies, 50).toFixed(2)}ms, p95=${percentile(latencies, 95).toFixed(2)}ms, max=${latencies[latencies.length - 1].toFixed(2)}ms)`
    );

    // 3. Rapid refresh clicks with excludeCert / excludeReg never repeat
    let prev = await reqNext(makerCookieA, '?issueDate=2026-12-24');
    const seenRefreshCerts = new Set<string>([String(prev.body.certificateNumber)]);
    const seenRefreshRegs = new Set<string>([String(prev.body.scrappingRegNumber)]);
    for (let i = 0; i < 20; i++) {
      const next = await reqNext(
        makerCookieA,
        `?issueDate=2026-12-24&excludeCert=${encodeURIComponent(String(prev.body.certificateNumber))}&excludeReg=${encodeURIComponent(String(prev.body.scrappingRegNumber))}`
      );
      assert.equal(next.status, 200);
      assert.notEqual(next.body.certificateNumber, prev.body.certificateNumber);
      assert.notEqual(next.body.scrappingRegNumber, prev.body.scrappingRegNumber);
      assert.equal(seenRefreshCerts.has(String(next.body.certificateNumber)), false);
      assert.equal(seenRefreshRegs.has(String(next.body.scrappingRegNumber)), false);
      seenRefreshCerts.add(String(next.body.certificateNumber));
      seenRefreshRegs.add(String(next.body.scrappingRegNumber));
      prev = next;
    }
    console.log('✓ 2. 20 rapid refresh clicks: every pair strictly fresh and unique');

    // 4. Multi-user / multi-tab isolation + cross-user hijacking blocked (409)
    const userAPair = await reqNext(makerCookieA, '?issueDate=2026-12-24');
    const userATab2Pair = await reqNext(makerCookieA, '?issueDate=2026-12-24');
    const userBPair = await reqNext(adminCookie, '?issueDate=2026-12-24');
    assert.notEqual(userAPair.body.certificateNumber, userATab2Pair.body.certificateNumber);
    assert.notEqual(userAPair.body.certificateNumber, userBPair.body.certificateNumber);

    const hijackPayload = {
      brand: 'parivahan',
      certificateNumber: userAPair.body.certificateNumber,
      scrappingRegNumber: userAPair.body.scrappingRegNumber,
      issueDate: '2026-12-24',
      handoverDate: '2026-12-23',
      ownerName: 'Hijack Attempt User',
      ownerAddress: 'Test Address',
      vehicleRegNumber: 'DL01HJ9999',
      make: 'Honda',
      model: 'Activa',
      manufactureYear: 2018,
      chassisNumber: 'CHHJ123456789',
      engineNumber: 'ENHJ123456789',
      rtoAuthority: 'DL01',
    };
    const hijackRes = await fetch(`${baseUrl}/api/certificates`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'XMLHttpRequest',
        'Idempotency-Key': `hijack_${crypto.randomBytes(6).toString('hex')}`,
        Cookie: adminCookie,
      },
      body: JSON.stringify(hijackPayload),
    });
    assert.equal(hijackRes.status, 409, `Expected 409 hijacking block, got ${hijackRes.status}`);
    const hijackJson = (await hijackRes.json()) as { code?: string };
    assert.equal(hijackJson.code, 'NUMBER_RESERVATION_CONFLICT');
    console.log('✓ 3. Multi-user/multi-tab isolation & cross-user reservation hijacking blocked (409)');

    // 5. Creation after reservation commits exact reserved pair atomically
    const validPayload = {
      ...hijackPayload,
      ownerName: 'Legitimate Reserved Owner',
      vehicleRegNumber: 'DL01OK1234',
      chassisNumber: 'CHOK123456789',
      engineNumber: 'ENOK123456789',
    };
    const createRes = await fetch(`${baseUrl}/api/certificates`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'XMLHttpRequest',
        'Idempotency-Key': `legit_${crypto.randomBytes(6).toString('hex')}`,
        Cookie: makerCookieA,
      },
      body: JSON.stringify(validPayload),
    });
    assert.equal(createRes.status, 201, `Expected 201 commit, got ${createRes.status}`);
    const createJson = (await createRes.json()) as { certificate: CertificateRecord };
    assert.equal(createJson.certificate.certificateNumber, userAPair.body.certificateNumber);
    assert.equal(createJson.certificate.scrappingRegNumber, userAPair.body.scrappingRegNumber);
    assert.equal(await store.isCertNumberReserved(createJson.certificate.certificateNumber), true);
    assert.equal(await store.isScrappingRegReserved(createJson.certificate.scrappingRegNumber), true);
    console.log('✓ 4. Certificate creation after reservation committed exact reserved pair atomically');

    // 6. Forced collision retry inside POST /api/certificates when submitted pair already exists in DB
    const collidingRes = await fetch(`${baseUrl}/api/certificates`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'XMLHttpRequest',
        'Idempotency-Key': `collide_${crypto.randomBytes(6).toString('hex')}`,
        Cookie: makerCookieA,
      },
      body: JSON.stringify({
        ...validPayload,
        vehicleRegNumber: 'DL01CL5678',
        chassisNumber: 'CHCL123456789',
        engineNumber: 'ENCL123456789',
      }),
    });
    assert.equal(collidingRes.status, 201, `Collision retry must succeed with fresh CSPRNG pair`);
    const collidingJson = (await collidingRes.json()) as { certificate: CertificateRecord };
    assert.notEqual(collidingJson.certificate.certificateNumber, userAPair.body.certificateNumber);
    assert.notEqual(collidingJson.certificate.scrappingRegNumber, userAPair.body.scrappingRegNumber);
    assert.match(collidingJson.certificate.certificateNumber, /^PS\/26\/R\d{7}$/);
    console.log('✓ 5. Forced NUMBER_COLLISION on issuance retried with fresh CSPRNG pair (201)');

    // 7. Browser refresh simulation: Tab 2's previously reserved pair still commits cleanly
    const tab2Res = await fetch(`${baseUrl}/api/certificates`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'XMLHttpRequest',
        'Idempotency-Key': `tab2_${crypto.randomBytes(6).toString('hex')}`,
        Cookie: makerCookieA,
      },
      body: JSON.stringify({
        ...validPayload,
        certificateNumber: userATab2Pair.body.certificateNumber,
        scrappingRegNumber: userATab2Pair.body.scrappingRegNumber,
        vehicleRegNumber: 'DL01TB2222',
        chassisNumber: 'CHTB222222222',
        engineNumber: 'ENTB222222222',
      }),
    });
    assert.equal(tab2Res.status, 201);
    const tab2Json = (await tab2Res.json()) as { certificate: CertificateRecord };
    assert.equal(tab2Json.certificate.certificateNumber, userATab2Pair.body.certificateNumber);
    console.log('✓ 6. Multi-tab / post-refresh hold preserved and committed cleanly');

    // 8. Scrap Root PIN-unlocked format verification
    const pinRes = await fetch(`${baseUrl}/api/auth/scrap-route/verify-pin`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'XMLHttpRequest',
        Cookie: makerCookieA,
      },
      body: JSON.stringify({ pin: '654321' }),
    });
    assert.equal(pinRes.status, 200);
    const srCookie = (pinRes.headers.get('set-cookie') || '').split(';')[0];
    const srNext = await reqNext(`${makerCookieA}; ${srCookie}`, '?issueDate=2026-12-24&brand=scrap_route');
    assert.equal(srNext.status, 200);
    assert.match(String(srNext.body.certificateNumber), /^SR\/26\/R\d{7}$/);
    assert.match(String(srNext.body.scrappingRegNumber), /^SR-REG-\d{6}$/);
    console.log('✓ 7. Scrap Root brand CSPRNG format verified (SR/YY/Rxxxxxxx & SR-REG-xxxxxx)');

    // 9. Isolated ledger unit tests: collision skipping, DB timeout fail-fast, TTL expiry & uncertain hold lock
    const ledger = createNumberReservationLedger({
      holdTtlMs: 1000,
      uncertainHoldTtlMs: 5000,
      recentExclusionTtlMs: 500,
      maxGenerationAttempts: 10,
    });
    const baseNow = 1_700_000_000_000;
    const collidingCerts = new Set(['PS/26/R1111111', 'PS/26/R2222222']);
    const collidingRegs = new Set(['REG-C111111']);
    let certIdx = 0;
    let regIdx = 0;
    const seqCerts = ['PS/26/R1111111', 'PS/26/R2222222', 'PS/26/R3333333'];
    const seqRegs = ['REG-C111111', 'REG-C222222', 'REG-C333333'];

    const fakeCollisionStore = {
      isCertNumberReserved: async (c: string) => collidingCerts.has(c),
      isScrappingRegReserved: async (r: string) => collidingRegs.has(r),
      getCertificateByNumber: async () => null,
      hasCertificateWithCertNumber: async () => false,
      hasCertificateWithScrappingReg: async () => false,
    };
    const skipped = await ledger.reserveFreshPair(fakeCollisionStore, {
      ownerKey: 'u1',
      now: baseNow,
      certGenerator: () => ({ certificateNumber: seqCerts[certIdx++], issueYearShort: '26' }),
      regGenerator: () => seqRegs[regIdx++],
    });
    assert.equal(skipped.certificateNumber, 'PS/26/R3333333');
    assert.equal(skipped.scrappingRegNumber, 'REG-C333333');
    assert.equal(certIdx, 3, 'Must retry past DB-reserved cert & reg collisions');
    console.log('✓ 8. Collision simulation skipped reserved cert/reg numbers and selected clean pair');

    // Abandoned TTL expiry vs uncertain-commit hold retention
    ledger.markCommitUncertain('PS/26/R4444444', 'REG-C444444', 'u1', 'parivahan', baseNow);
    const countsBefore = ledger.getActiveHoldCounts(baseNow + 100);
    assert.equal(countsBefore.certHolds, 2);
    assert.equal(countsBefore.uncertainHolds, 1);
    const countsAfterNormalTtl = ledger.getActiveHoldCounts(baseNow + 1500);
    assert.equal(countsAfterNormalTtl.certHolds, 1, 'Abandoned normal hold must expire; uncertain hold must stay locked');
    assert.equal(countsAfterNormalTtl.uncertainHolds, 1);
    assert.equal(
      ledger.checkOwnershipForCommit('PS/26/R4444444', 'REG-C444444', 'u2', baseNow + 1500).ok,
      false,
      'Uncertain hold must still block reuse by another session after normal TTL'
    );
    const countsAfterUncertainTtl = ledger.getActiveHoldCounts(baseNow + 6000);
    assert.equal(countsAfterUncertainTtl.certHolds, 0);
    console.log('✓ 9. Abandoned hold TTL expiry & uncertain-commit hold lock verified');

    // DB timeout simulation: fails fast (zero invented fallback)
    const timeoutStore = {
      isCertNumberReserved: async () => {
        throw new Error('Supabase read timeout');
      },
      isScrappingRegReserved: async () => false,
      getCertificateByNumber: async () => null,
      hasCertificateWithCertNumber: async () => false,
      hasCertificateWithScrappingReg: async () => false,
    };
    await assert.rejects(
      () => ledger.reserveFreshPair(timeoutStore, { ownerKey: 'u1', now: baseNow }),
      /Supabase read timeout/
    );
    // Also verify HTTP route returns 503 on store failure without inventing numbers
    const origIsReserved = store.isCertNumberReserved.bind(store);
    (store as { isCertNumberReserved: typeof origIsReserved }).isCertNumberReserved = async () => {
      throw new Error('Simulated Supabase timeout');
    };
    try {
      const failRes = await reqNext(makerCookieA, '?issueDate=2026-12-24');
      assert.equal(failRes.status, 503, 'DB timeout must return 503');
      assert.equal(failRes.body.code, 'NEXT_NUMBER_API_FAILURE');
      assert.equal(failRes.body.certificateNumber, undefined, 'Must never invent fallback number on DB failure');
    } finally {
      (store as { isCertNumberReserved: typeof origIsReserved }).isCertNumberReserved = origIsReserved;
    }
    console.log('✓ 10. DB timeout simulation returned 503 safely with zero unverified fallback numbers');

    // Sanity check canonical hash of saved cert & zero duplicate cert/reg in store
    const allCerts = await store.getAllCertificates();
    const allCertNos = new Set(allCerts.map((c) => c.certificateNumber));
    const allRegNos = new Set(allCerts.map((c) => c.scrappingRegNumber));
    assert.equal(allCertNos.size, allCerts.length);
    assert.equal(allRegNos.size, allCerts.length);
    assert.equal(
      allCerts.every((c) => c.canonicalHash === computeCanonicalHashV2({ ...c, qrToken: c.qrToken || generateQrToken() })),
      true
    );
    console.log(`✓ 11. Zero duplicates across ${allCerts.length} committed certificates in isolated store`);
    console.log('\nALL RANDOM NUMBER GENERATOR CONCURRENCY & SAFETY TESTS PASSED!');
  } finally {
    server.close();
  }
}

run().catch((err) => {
  console.error('TEST FAILED:', err);
  process.exit(1);
});
