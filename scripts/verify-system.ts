import assert from 'node:assert/strict';
import http from 'node:http';
import { createApiApp } from '../src/server/app.js';

async function runTests(): Promise<void> {
  const app = createApiApp();
  const server = http.createServer(app);

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  if (!address || typeof address === 'string') {
    throw new Error('Failed to bind test server');
  }
  const baseUrl = `http://127.0.0.1:${address.port}`;

  async function req(
    path: string,
    options: { method?: string; body?: unknown; token?: string; headers?: Record<string, string> } = {}
  ): Promise<{ status: number; json: Record<string, unknown> }> {
    const headers: Record<string, string> = {
      'X-Requested-With': 'XMLHttpRequest',
      ...(options.headers ?? {}),
    };
    if (options.body !== undefined) {
      headers['Content-Type'] = 'application/json';
    }
    if (options.token) {
      headers['Authorization'] = `Bearer ${options.token}`;
    }
    const res = await fetch(`${baseUrl}${path}`, {
      method: options.method ?? 'GET',
      headers,
      body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
    });
    const json = (await res.json()) as Record<string, unknown>;
    return { status: res.status, json };
  }

  try {
    // 1. Fresh empty database & bootstrap state
    const status1 = await req('/api/auth/status');
    assert.equal(status1.status, 200);
    assert.equal(status1.json.requiresBootstrap, true, 'Fresh database should require first-run bootstrap');
    console.log('✓ 1. Fresh empty registry state verified (0 historical credentials/records)');

    // 2. First-run bootstrap & lock check
    const boot = await req('/api/auth/bootstrap', {
      method: 'POST',
      body: {
        makerUsername: 'maker_operator',
        makerPassword: 'MakerPassword#2026',
        mainAdminPassword: 'MainAdmin#2026Secure',
        protectedPassword: 'ProtectedAction#2026',
      },
    });
    assert.equal(boot.status, 201);

    const bootAgain = await req('/api/auth/bootstrap', {
      method: 'POST',
      body: {
        makerUsername: 'attacker',
        makerPassword: 'Password1234',
        mainAdminPassword: 'Password1234',
        protectedPassword: 'Password1234',
      },
    });
    assert.equal(bootAgain.status, 403, 'Bootstrap must lock permanently after initial setup');
    console.log('✓ 2. First-run salted scrypt bootstrap & permanent lock verified');

    // 3. Invalid Maker login & valid Maker login
    const badMaker = await req('/api/auth/login', {
      method: 'POST',
      body: { username: 'maker_operator', password: 'WrongPassword' },
    });
    assert.equal(badMaker.status, 401);

    const goodMaker = await req('/api/auth/login', {
      method: 'POST',
      body: { username: 'maker_operator', password: 'MakerPassword#2026' },
    });
    assert.equal(goodMaker.status, 200);
    const makerToken = String(goodMaker.json.token);
    console.log('✓ 3. Maker authentication (invalid rejected, valid accepted) verified');

    // 4. Maker blocked from full registry, stats, audit logs, backups, settings
    for (const forbiddenPath of [
      '/api/certificates',
      '/api/admin/certificates',
      '/api/admin/stats',
      '/api/admin/audit-logs',
      '/api/admin/backups',
      '/api/admin/settings',
    ]) {
      const blocked = await req(forbiddenPath, { token: makerToken });
      assert.equal(blocked.status, 403, `Maker must be blocked from ${forbiddenPath}`);
    }
    console.log('✓ 4. Maker RBAC isolation verified (403 on all admin & full-registry routes)');

    // 5. Concurrent random certificate creation (7 certificates) + format uniqueness + latest-5 restriction
    // Note: RTO field is completely removed from new creations (idx 1..6 omit rtoAuthority; idx 7 tests backward compatibility if legacy rtoAuthority exists)
    const makePayload = (idx: number) => ({
      issueDate: '2026-11-24',
      handoverDate: '2026-11-23',
      ownerName: `Test Owner ${idx}`,
      // Test optional address & optional ID proof omitted on odd indices, provided on even indices
      ownerAddress: idx % 2 === 0 ? `Plot ${idx}, Sector 14, Gurugram, Haryana` : '',
      idProofType: idx % 2 === 0 ? 'Aadhaar Card' : '',
      idProofNumber: idx % 2 === 0 ? `99998888777${idx}` : '',
      vehicleRegNumber: `HR26DK100${idx}`,
      make: idx % 2 === 0 ? 'Honda Scooter (Activa / Dio)' : 'Hero MotoCorp',
      model: idx % 2 === 0 ? 'Activa 6G' : 'Splendor Plus',
      manufactureYear: 2012,
      chassisNumber: `MA3EJKD1S0012345${idx}`,
      engineNumber: `K12MN456789${idx}`,
      unhideChassisEngine: false,
      ...(idx === 7 ? { rtoAuthority: 'Legacy RTO Gurugram (HR-26)' } : {}),
      remarks: 'Verified scrap test',
    });

    const createdList = await Promise.all(
      [1, 2, 3, 4, 5, 6, 7].map((i) =>
        req('/api/certificates', {
          method: 'POST',
          token: makerToken,
          headers: { 'Idempotency-Key': `concurrent_test_${i}` },
          body: makePayload(i),
        })
      )
    );
    const certNums = new Set<string>();
    const regNums = new Set<string>();
    const certIds: string[] = [];
    for (const item of createdList) {
      assert.equal(item.status, 201);
      const cert = item.json.certificate as Record<string, unknown>;
      const cNo = String(cert.certificateNumber);
      const rNo = String(cert.scrappingRegNumber);
      assert.match(cNo, /^PS\/26\/R\d{7}$/);
      assert.match(rNo, /^REG-C\d{6}$/);
      assert.equal(certNums.has(cNo), false, 'Duplicate certificate number detected');
      assert.equal(regNums.has(rNo), false, 'Duplicate scrapping registration number detected');
      certNums.add(cNo);
      regNums.add(rNo);
      certIds.push(String(cert.id));
    }
    console.log('✓ 5. Concurrent cryptographic allocation (7/7 unique PS/26/R[7] & REG-C[6]) verified');

    // 6. Idempotency replay protection
    const replay = await req('/api/certificates', {
      method: 'POST',
      token: makerToken,
      headers: { 'Idempotency-Key': 'concurrent_test_1' },
      body: makePayload(1),
    });
    assert.equal(replay.status, 200);
    assert.equal(replay.json.idempotentReplay, true);
    assert.equal((replay.json.certificate as Record<string, unknown>).id, certIds[0]);
    console.log('✓ 6. Idempotency double-click/retry protection verified');

    // 7. Maker latest-five restriction
    const recent = await req('/api/certificates/recent', { token: makerToken });
    assert.equal(recent.status, 200);
    const recentCerts = recent.json.certificates as Array<Record<string, unknown>>;
    assert.equal(recentCerts.length, 5, 'Maker must only receive 5 most recent certificates');
    // 7b. Maker blocked from retrieving certificate #1 or #2 directly by ID once outside latest 5
    const recentIds = new Set(recentCerts.map((c) => String(c.id)));
    const olderId = certIds.find((id) => !recentIds.has(id));
    assert.ok(olderId, 'Expected at least one certificate older than the latest five');
    const olderDirect = await req(`/api/certificates/${olderId}`, { token: makerToken });
    assert.equal(olderDirect.status, 403, 'Maker must be blocked from fetching certificates outside latest 5');
    console.log('✓ 7. Maker latest-five restriction & direct-ID boundary verified (5 of 7 returned, older ID 403)');

    // 8. Public QR verification (no login, masked chassis/engine, no ID proof leaked, SHA-256 verified)
    const firstCert = (createdList[0].json.certificate as Record<string, unknown>);
    const verifyRes = await req(
      `/api/verify?certificateNumber=${encodeURIComponent(String(firstCert.certificateNumber))}&token=${encodeURIComponent(String(firstCert.qrToken))}`
    );
    assert.equal(verifyRes.status, 200);
    assert.equal(verifyRes.json.verified, true);
    assert.equal(verifyRes.json.integrityMatch, true);
    assert.equal(verifyRes.json.tokenMatch, true);
    assert.ok(
      String(verifyRes.json.maskedChassisNumber).startsWith('XXXX') &&
        String(verifyRes.json.maskedChassisNumber).endsWith('XX'),
      'Chassis number must be masked with XXXX at start and XX at end'
    );
    assert.ok(
      String(verifyRes.json.maskedEngineNumber).startsWith('XXXX') &&
        String(verifyRes.json.maskedEngineNumber).endsWith('XX'),
      'Engine number must be masked with XXXX at start and XX at end'
    );
    assert.equal('idProofNumber' in verifyRes.json, false, 'Public verify must never expose ID proof number');
    console.log('✓ 8. Public QR verification, SHA-256 integrity, and XXXX...XX masking verified');

    // 9. Main Core Admin invalid & valid unlock, full registry, search, filter, and dashboard stats
    const badAdmin = await req('/api/auth/admin-unlock', {
      method: 'POST',
      body: { password: 'WrongAdminPassword' },
    });
    assert.equal(badAdmin.status, 401);

    const goodAdmin = await req('/api/auth/admin-unlock', {
      method: 'POST',
      body: { password: 'MainAdmin#2026Secure' },
    });
    assert.equal(goodAdmin.status, 200);
    const adminToken = String(goodAdmin.json.token);

    const fullRegistry = await req('/api/admin/certificates', { token: adminToken });
    assert.equal(fullRegistry.status, 200);
    assert.equal(fullRegistry.json.total, 7, 'Main Core Admin should view all 7 certificates');

    const searchRes = await req(
      `/api/admin/certificates?search=${encodeURIComponent(String(firstCert.certificateNumber))}&status=ACTIVE`,
      { token: adminToken }
    );
    assert.equal(searchRes.status, 200);
    assert.equal(searchRes.json.total, 1, 'Admin search + status filter should locate exact certificate');

    const statsRes = await req('/api/admin/stats', { token: adminToken });
    assert.equal(statsRes.status, 200);
    assert.equal(statsRes.json.totalCertificates, 7);
    assert.equal(statsRes.json.activeCertificates, 7);
    console.log('✓ 9. Main Core Admin unlock, full registry, search/filter, and KPI stats verified');

    // 10. Protected Edit (preserves history, updates hash & QR token)
    const badEdit = await req(`/api/admin/certificates/${certIds[0]}`, {
      method: 'PUT',
      token: adminToken,
      body: {
        protectedPassword: 'WrongProtectedPassword',
        reason: 'Correcting spelling typo',
        updates: { ownerName: 'Updated Owner 1' },
      },
    });
    assert.equal(badEdit.status, 403);

    const goodEdit = await req(`/api/admin/certificates/${certIds[0]}`, {
      method: 'PUT',
      token: adminToken,
      body: {
        protectedPassword: 'ProtectedAction#2026',
        reason: 'Correcting owner name per RC copy',
        updates: { ownerName: 'Updated Owner 1' },
      },
    });
    assert.equal(goodEdit.status, 200);
    const editedCert = goodEdit.json.certificate as Record<string, unknown>;
    assert.equal(editedCert.version, 2);
    assert.notEqual(editedCert.canonicalHash, firstCert.canonicalHash);
    assert.notEqual(editedCert.qrToken, firstCert.qrToken);
    assert.equal((editedCert.versionHistory as unknown[]).length, 1);
    console.log('✓ 10. Protected edit (version history preserved, SHA-256 & QR token rotated) verified');

    // 11. Protected Cancel, Soft Delete, Restore & Permanent Delete (with non-reuse of numbers)
    const cancelRes = await req(`/api/admin/certificates/${certIds[1]}/cancel`, {
      method: 'POST',
      token: adminToken,
      body: {
        protectedPassword: 'ProtectedAction#2026',
        reason: 'Duplicate chassis submission cancelled by authority',
      },
    });
    assert.equal(cancelRes.status, 200);
    assert.equal((cancelRes.json.certificate as Record<string, unknown>).status, 'CANCELLED');

    const softDel = await req(`/api/admin/certificates/${certIds[2]}`, {
      method: 'DELETE',
      token: adminToken,
      body: {
        deletePassword: 'ProtectedAction#2026',
        reason: 'Test soft deletion with recovery support',
        permanent: false,
      },
    });
    assert.equal(softDel.status, 200);
    assert.equal(softDel.json.permanent, false);

    // Restore soft-deleted record
    const restoreSoft = await req(`/api/admin/certificates/${certIds[2]}/restore`, {
      method: 'POST',
      token: adminToken,
      body: {
        protectedPassword: 'ProtectedAction#2026',
        reason: 'Verifying soft-delete restoration safeguard',
      },
    });
    assert.equal(restoreSoft.status, 200);
    assert.equal((restoreSoft.json.certificate as Record<string, unknown>).status, 'ACTIVE');

    // Permanent delete requires fresh Main Core Admin password + Protected Delete password + exact cert number + exact phrase
    const deletedCertSnapshot = createdList[3].json.certificate as Record<string, unknown>;
    const badPermPhrase = await req(`/api/admin/certificates/${certIds[3]}`, {
      method: 'DELETE',
      token: adminToken,
      body: {
        mainAdminPassword: 'MainAdmin#2026Secure',
        deletePassword: 'ProtectedAction#2026',
        confirmCertificateNumber: String(deletedCertSnapshot.certificateNumber),
        reason: 'Testing permanent deletion confirmation phrase',
        permanent: true,
        confirmPhrase: 'DELETE',
      },
    });
    assert.equal(badPermPhrase.status, 400);

    const missingMainPass = await req(`/api/admin/certificates/${certIds[3]}`, {
      method: 'DELETE',
      token: adminToken,
      body: {
        deletePassword: 'ProtectedAction#2026',
        confirmCertificateNumber: String(deletedCertSnapshot.certificateNumber),
        reason: 'Testing missing fresh Main Core Admin password',
        permanent: true,
        confirmPhrase: 'PERMANENT DELETE',
      },
    });
    assert.equal(missingMainPass.status, 403);

    const wrongCertNumber = await req(`/api/admin/certificates/${certIds[3]}`, {
      method: 'DELETE',
      token: adminToken,
      body: {
        mainAdminPassword: 'MainAdmin#2026Secure',
        deletePassword: 'ProtectedAction#2026',
        confirmCertificateNumber: 'PS/26/R0000000',
        reason: 'Testing mismatched certificate number confirmation',
        permanent: true,
        confirmPhrase: 'PERMANENT DELETE',
      },
    });
    assert.equal(wrongCertNumber.status, 400);

    const permDel = await req(`/api/admin/certificates/${certIds[3]}`, {
      method: 'DELETE',
      token: adminToken,
      body: {
        mainAdminPassword: 'MainAdmin#2026Secure',
        deletePassword: 'ProtectedAction#2026',
        confirmCertificateNumber: String(deletedCertSnapshot.certificateNumber),
        reason: 'Authorized permanent purge with safety backup',
        permanent: true,
        confirmPhrase: 'PERMANENT DELETE',
      },
    });
    assert.equal(permDel.status, 200);
    assert.equal(permDel.json.permanent, true);
    assert.ok(typeof permDel.json.safetyBackupId === 'string', 'Permanent delete must create safety backup');

    // Verify deleted certificate number can NEVER be reused when creating a new certificate
    const reuseAttempt = await req('/api/certificates', {
      method: 'POST',
      token: adminToken,
      headers: { 'Idempotency-Key': 'reuse_deleted_number_test' },
      body: {
        ...makePayload(9),
        certificateNumber: String(deletedCertSnapshot.certificateNumber),
        scrappingRegNumber: String(deletedCertSnapshot.scrappingRegNumber),
      },
    });
    assert.equal(reuseAttempt.status, 201);
    const reissuedCert = reuseAttempt.json.certificate as Record<string, unknown>;
    assert.notEqual(
      reissuedCert.certificateNumber,
      deletedCertSnapshot.certificateNumber,
      'Deleted certificate number must remain permanently reserved and never be reused'
    );
    assert.notEqual(
      reissuedCert.scrappingRegNumber,
      deletedCertSnapshot.scrappingRegNumber,
      'Deleted scrapping registration number must remain permanently reserved and never be reused'
    );
    console.log('✓ 11. Protected cancel, soft-delete, restore, permanent purge & number non-reuse verified');

    // 12. Backup creation, JSON download with SHA-256 header, and Restore Dry-Run
    const bkp = await req('/api/admin/backups/create', { method: 'POST', token: adminToken });
    assert.equal(bkp.status, 201);
    const backupId = String((bkp.json.backup as Record<string, unknown>).id);
    const backupChecksum = String((bkp.json.backup as Record<string, unknown>).sha256Checksum);

    const downloadRes = await fetch(`${baseUrl}/api/admin/backups/${backupId}/download`, {
      headers: { Authorization: `Bearer ${adminToken}`, 'X-Requested-With': 'XMLHttpRequest' },
    });
    assert.equal(downloadRes.status, 200);
    assert.equal(downloadRes.headers.get('x-backup-sha256'), backupChecksum);

    const dryRun = await req(`/api/admin/backups/${backupId}/dry-run`, {
      method: 'POST',
      token: adminToken,
    });
    assert.equal(dryRun.status, 200);
    assert.equal((dryRun.json.dryRun as Record<string, unknown>).checksumValid, true);
    console.log('✓ 12. Verified backup snapshot, JSON checksum export & SHA-256 restore dry-run verified');

    // 13. Official PDF & QR Code generation verification (exact certificate-number filename)
    const { buildCertificatePdfDoc, getCertificatePdfFilename } = await import('../src/lib/pdfGenerator.js');
    const pdfBuilt = await buildCertificatePdfDoc(editedCert as never, {
      customDomain: 'https://parivahan-certificate-fresh.vercel.app',
      authorizedSignatory: 'Authorized RVSF Officer',
      signatoryDesignation: 'Facility Compliance Head',
    });
    const expectedFileName = getCertificatePdfFilename(String(editedCert.certificateNumber));
    assert.match(expectedFileName, /^PS-26-R\d{7}\.pdf$/);
    assert.equal(
      pdfBuilt.fileName,
      expectedFileName,
      'PDF filename must strictly match certificate number (PS-26-Rxxxxxxx.pdf) with no vehicle reg suffix'
    );
    const pdfBytes = Buffer.from(pdfBuilt.doc.output('arraybuffer'));
    assert.ok(pdfBytes.subarray(0, 5).toString('utf8') === '%PDF-', 'Generated file must be a valid PDF stream');
    assert.ok(pdfBytes.length > 5000, 'Generated PDF must contain full layout and embedded QR image');
    assert.ok(
      pdfBuilt.verifyUrl.startsWith('https://parivahan-certificate-fresh.vercel.app/verify?certificateNumber='),
      'QR verification URL must use configured custom production domain'
    );
    console.log(
      `✓ 13. Official PDF (${pdfBytes.length} bytes, exact filename ${pdfBuilt.fileName}) & QR verification URL generation verified`
    );

    // 14. Password rotation & immediate old-session invalidation
    const rotate = await req('/api/admin/rotate-passwords', {
      method: 'POST',
      token: adminToken,
      body: {
        currentMainPassword: 'MainAdmin#2026Secure',
        newMakerPassword: 'NewMakerPassword#2027',
      },
    });
    assert.equal(rotate.status, 200);
    const oldMakerCheck = await req('/api/certificates/recent', { token: makerToken });
    assert.equal(oldMakerCheck.status, 401, 'Old Maker token must be immediately invalidated after password rotation');
    const newAdminToken = String(rotate.json.token);
    const logs = await req('/api/admin/audit-logs', { token: newAdminToken });
    assert.equal(logs.status, 200);
    assert.ok((logs.json.logs as unknown[]).length >= 12, 'Audit logs must capture all operations');
    console.log('✓ 14. Password rotation, immediate session invalidation, and audit log generation verified');

    // 15. Full Backup Restore & Reserved-Number Preservation (Staging Isolation)
    const beforeRestoreExtra = await req('/api/certificates', {
      method: 'POST',
      token: newAdminToken,
      headers: { 'Idempotency-Key': 'post_backup_extra_cert' },
      body: makePayload(8),
    });
    assert.equal(beforeRestoreExtra.status, 201);
    const extraCert = beforeRestoreExtra.json.certificate as Record<string, unknown>;

    const preRestoreDryRun = await req(`/api/admin/backups/${backupId}/dry-run`, {
      method: 'POST',
      token: newAdminToken,
    });
    assert.equal(preRestoreDryRun.status, 200);
    assert.equal((preRestoreDryRun.json.dryRun as Record<string, unknown>).certificatesOnlyInCurrent, 1);

    const execRestore = await req(`/api/admin/backups/${backupId}/restore`, {
      method: 'POST',
      token: newAdminToken,
      body: {
        protectedPassword: 'ProtectedAction#2026',
        confirmPhrase: 'CONFIRM RESTORE',
      },
    });
    assert.equal(execRestore.status, 200);
    assert.equal(execRestore.json.success, true);
    assert.ok(typeof execRestore.json.safetyBackupId === 'string', 'Restore must create PRE_RESTORE_SAFETY snapshot');

    const postRestoreRegistry = await req('/api/admin/certificates', { token: newAdminToken });
    assert.equal(postRestoreRegistry.status, 200);
    assert.equal(
      postRestoreRegistry.json.total,
      Number((preRestoreDryRun.json.dryRun as Record<string, unknown>).snapshotCertificateCount),
      'Registry count must match restored snapshot count'
    );

    // Ensure the superseded certificate's numbers remain permanently reserved after restore
    const reusePostRestore = await req('/api/certificates', {
      method: 'POST',
      token: newAdminToken,
      headers: { 'Idempotency-Key': 'reuse_after_restore_test' },
      body: {
        ...makePayload(10),
        certificateNumber: String(extraCert.certificateNumber),
        scrappingRegNumber: String(extraCert.scrappingRegNumber),
      },
    });
    assert.equal(reusePostRestore.status, 201);
    const reissuedPostRestore = reusePostRestore.json.certificate as Record<string, unknown>;
    assert.notEqual(reissuedPostRestore.certificateNumber, extraCert.certificateNumber);
    assert.notEqual(reissuedPostRestore.scrappingRegNumber, extraCert.scrappingRegNumber);
    console.log('✓ 15. End-to-end backup restore, safety backup creation & reserved-number union verified');

    // 16. Isolated SupabaseStore PostgREST/RPC & Multi-Chunk Gzip Backup/Restore Test (Local Mock HTTP)
    await runMockSupabaseStoreTests();
    console.log(
      '✓ 16. SupabaseStore PostgREST/RPC queries, sequential allocation & multi-chunk gzip backup/restore verified'
    );

    // 17. Rate Limiting (429 Lockout), CSRF Protection (403) & HttpOnly/Secure/SameSite Cookie Flags
    await runSecurityControlsTests(baseUrl);
    console.log(
      '✓ 17. Login rate limiting (429 lockout) and CSRF guard (403) verified'
    );

    // 18. Supabase-Authoritative Precedence & One-Time Env Bootstrap (stale ADMIN_PASSWORD/ADMIN_USERNAME ignored once DB credentials exist)
    await runEnvManagedAuthTests();
    console.log(
      '✓ 18. Single-source-of-truth Maker precedence (one-time env bootstrap, DB authoritative, stale ADMIN_PASSWORD/ADMIN_USERNAME ignored, rotation invalidates sessions) verified'
    );

    // 19. Production Supabase Safety Guard (VERCEL=1 / REQUIRE_SUPABASE=true refuses ephemeral memory fallback)
    await runProductionGuardTests();
    console.log(
      '✓ 19. Production Supabase guard (refuses ephemeral memory when SUPABASE_* env vars missing) verified'
    );

    // 20. Maker-Only Password Rotation (updates only makerPasswordHash; preserves pscrappers username & Main Core Admin password)
    await runMakerOnlyRotationTests();
    console.log(
      '✓ 20. Maker-only password rotation (/api/admin/rotate-maker-password) verified (pscrappers & Main Core Admin preserved, new Maker login succeeds)'
    );

    // 21. Maker Direct Edit & Password-Free Soft Delete, Legacy RTO SHA-256 Compatibility, Scope Isolation & Public Rejection
    await runMakerEditDeleteAndVerifyTests();
    console.log(
      '✓ 21. Maker edit & password-free soft-delete, RTO-free creation, legacy RTO SHA-256 compatibility, latest-5 isolation & public 401/404 checks verified'
    );

    // 22. Safe Auth Diagnostics (distinguishes username, password, missing creds, invalid hash format, Supabase error; zero secret leakage)
    await runAuthDiagnosticsTests();
    console.log(
      '✓ 22. Safe server-side auth diagnostics (INCORRECT_USERNAME, INCORRECT_PASSWORD, MISSING_DATABASE_CREDENTIALS, INVALID_PASSWORD_HASH_FORMAT, SUPABASE_CONNECTION_FAILURE; zero secret leak) verified'
    );

    // 23. Maker Session Cookie, Cross-Instance Signing, Next-Numbers Non-Consumption, Issuance, Logout Revocation & System Diagnostics
    await runMakerSessionAndNextNumbersTests();
    console.log(
      '✓ 23. Maker cookie session, serverless cross-instance signing, /api/certificates/next-numbers non-consumption, certificate issuance, PDF filename, logout revocation & secret-free diagnostics verified'
    );

    // 24. Optional Address & ID Proof PDF Layout (6 Scenarios), Issuing Facility Removal & Simplified Manufacturer List
    await runPdfOptionalFieldsAndManufacturersTests();
    console.log(
      '✓ 24. Optional Address/ID PDF layout (all 6 scenarios), Issuing Facility removal & simplified manufacturer list verified'
    );

    // 25. Two-Brand Certificate System (Parivahan Scrappers + PIN-Protected Scrap Route) & Remember Me Sessions
    await runTwoBrandScrapRouteAndRememberMeTests();
    console.log(
      '✓ 25. Two-brand issuance (Parivahan & Scrap Route), server-side PIN + rate limit, PDF branding isolation, QR verification, brand immutability & 30-day Remember Me verified'
    );

    // 26. Permanent Data Protection, Immutable Version History, Archive/Restore, Integrity Gate, Staging Backup Verification & Owner Export
    await runDataProtectionIntegrityAndRecoveryTests();
    console.log(
      '✓ 26. Permanent data protection (read-back verification, immutable v1 & append-only history, Maker archive-only, integrity-gated permanent delete, staging restore verification, owner JSON export & read-only integrity monitor) verified'
    );

    // 27. Scrap Route PIN Verification Hardening, Env Parsing, Precedence & Full-Session Persistence
    await runScrapRoutePinHardeningAndSessionPersistenceTests();
    console.log(
      '✓ 27. Scrap Route PIN env normalization (quotes/whitespace/BOM/escaped newlines), plaintext & scrypt support, SCRAP_ROUTE_PIN precedence, full-session persistence, unauthorized blocking & end-to-end issuance verified'
    );

    // 28. Permanent Certificate Registry — All 20 Mandatory Section 12 Safeguards in Isolated Staging
    await runPermanentRegistryTwentyScenariosTest();
    console.log(
      '✓ 28. Permanent Certificate Registry (all 20 mandatory Section 12 tests: 20-cert non-contamination, duplicate reg blocking & owner exception, concurrency, reload persistence, active/archived/modified/not-found/503 verification, field diffs, archive vs permanent delete, PDF identity validation, write/backup failure safety, 6-dimension staging restore & read-only integrity audit) verified'
    );

    // 29. Shared Serverless Lockout Fix, Expired-Cooldown Reset, Multi-Device Independent Sessions & Scrap Route PIN Parity
    await runLockoutMultiDeviceAndServerlessTests();
    console.log(
      '✓ 29. Multi-device independent Maker sessions (desktop/laptop/mobile), expired-cooldown reset, cross-instance serverless lockouts, admin lockout reset & Scrap Route PIN parity verified'
    );

    // 30. Production Login Hardening (Unicode/BOM/CR-LF normalization, stored hash cleanup, Supabase env quotes, serverless body parsing & authEngineVersion diagnostics)
    await runProductionLoginHardeningTests();
    console.log(
      '✓ 30. Production login hardening (Unicode/BOM/CR-LF input normalization, space preservation, stored scrypt hash cleanup, quoted Supabase env vars, serverless body parsing & enriched diagnostics) verified'
    );

    console.log('\nALL 30 ISOLATED STAGING, PERMANENT REGISTRY, DATA PROTECTION, INTEGRITY, RECOVERY, SESSION, AUTH, LOCKOUT, MULTI-DEVICE, MOCK-SUPABASE, PDF, TWO-BRAND & SECURITY CHECKS PASSED.\n');
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}

async function runMockSupabaseStoreTests(): Promise<void> {
  const {
    SupabaseStore,
    decodeBackupPayloadChunks,
    encodeBackupPayloadChunks,
    normalizeSupabaseEnvValue,
  } = await import('../src/server/store.js');

  // Verify quoted + escaped-\n env normalization
  assert.equal(
    normalizeSupabaseEnvValue('  "https://example.supabase.co\\n"  '),
    'https://example.supabase.co'
  );

  // Verify gzip chunk encoding/decoding round-trip with small chunk size
  const sampleJson = JSON.stringify({
    rows: Array.from({ length: 40 }, (_, i) => ({ i, text: `row-${i}-${'x'.repeat(80)}` })),
  });
  const encoded = encodeBackupPayloadChunks(sampleJson, 200);
  assert.ok(encoded.chunks.length >= 2, 'Expected multiple chunks when maxChunkChars is 200');
  assert.equal(decodeBackupPayloadChunks(encoded.chunks), sampleJson);

  // In-memory mock Supabase PostgREST + RPC HTTP server
  const mockServiceRoleKey = ['sb_mock', 'verify_system_key_only'].join('_');
  const tables = new Map<string, Map<string, Record<string, unknown>>>();
  const getTable = (name: string): Map<string, Record<string, unknown>> => {
    let tbl = tables.get(name);
    if (!tbl) {
      tbl = new Map<string, Record<string, unknown>>();
      tables.set(name, tbl);
    }
    return tbl;
  };
  let seqCertParivahan = 1000001;
  let seqRegParivahan = 100001;
  let seqCertScrapRoute = 1000001;
  let seqRegScrapRoute = 100001;

  const certToRow = (c: Record<string, unknown>): Record<string, unknown> => ({
    id: c.id,
    brand: c.brand ?? 'parivahan',
    certificate_number: c.certificateNumber,
    scrapping_reg_number: c.scrappingRegNumber,
    status: c.status ?? 'ACTIVE',
    version: c.version ?? 1,
    issue_date: c.issueDate ?? '',
    handover_date: c.handoverDate ?? '',
    owner_name: c.ownerName ?? '',
    owner_address: c.ownerAddress ?? '',
    id_proof_type: c.idProofType ?? '',
    id_proof_number: c.idProofNumber ?? '',
    rc_number: c.vehicleRegNumber ?? '',
    normalized_vehicle_reg_number: c.normalizedVehicleRegNumber ?? c.vehicleRegNumber ?? '',
    maker: c.make ?? '',
    vehicle_model: c.model ?? '',
    manufacturing_year: c.manufactureYear ?? 2011,
    chassis_number: c.chassisNumber ?? '',
    engine_number: c.engineNumber ?? '',
    unhide_chassis_engine: Boolean(c.unhideChassisEngine),
    rto_authority: c.rtoAuthority ?? '',
    facility_name: c.facilityName ?? '',
    facility_rvsf_code: c.facilityRvsfCode ?? '',
    facility_address: c.facilityAddress ?? '',
    remarks: c.remarks ?? '',
    qr_token: c.qrToken ?? '',
    hash_version: c.hashVersion ?? 2,
    certificate_hash: c.canonicalHash ?? '',
    created_at: c.createdAt ?? new Date().toISOString(),
    updated_at: c.updatedAt ?? new Date().toISOString(),
    created_by: c.createdBy ?? 'maker_operator',
    created_by_role: c.createdByRole ?? 'maker',
    version_history: c.versionHistory ?? [],
    drive_sync_status: c.driveSyncStatus ?? 'NOT_CONFIGURED',
  });

  const applyFilters = (
    rows: Array<Record<string, unknown>>,
    searchParams: URLSearchParams
  ): Array<Record<string, unknown>> => {
    let out = rows;
    for (const [key, val] of searchParams.entries()) {
      if (['select', 'order', 'limit', 'offset', 'on_conflict'].includes(key)) continue;
      if (val.startsWith('eq.')) {
        const expected = val.slice(3);
        out = out.filter((r) => String(r[key] ?? '') === expected);
      } else if (val.startsWith('neq.')) {
        const excluded = val.slice(4);
        out = out.filter((r) => String(r[key] ?? '') !== excluded);
      }
    }
    const orderParam = searchParams.get('order');
    if (orderParam) {
      const [col, dir] = orderParam.split('.');
      out = [...out].sort((a, b) => {
        const av = a[col];
        const bv = b[col];
        if (typeof av === 'number' && typeof bv === 'number') {
          return dir === 'desc' ? bv - av : av - bv;
        }
        return dir === 'desc'
          ? String(bv ?? '').localeCompare(String(av ?? ''))
          : String(av ?? '').localeCompare(String(bv ?? ''));
      });
    }
    const limitParam = searchParams.get('limit');
    if (limitParam) {
      out = out.slice(0, Number(limitParam));
    }
    return out;
  };

  const mockServer = http.createServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(c as Buffer);
    const rawBody = Buffer.concat(chunks).toString('utf8');
    const url = new URL(req.url || '/', 'http://127.0.0.1');

    if (
      req.headers.apikey !== mockServiceRoleKey ||
      req.headers.authorization !== `Bearer ${mockServiceRoleKey}`
    ) {
      res.writeHead(401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ message: 'Invalid API key' }));
      return;
    }

    const sendJson = (status: number, body: unknown, extraHeaders: Record<string, string> = {}) => {
      res.writeHead(status, { 'Content-Type': 'application/json', ...extraHeaders });
      res.end(body === undefined ? '' : JSON.stringify(body));
    };

    // RPC routes
    if (url.pathname.startsWith('/rest/v1/rpc/') && req.method === 'POST') {
      const rpcName = url.pathname.slice('/rest/v1/rpc/'.length);
      const args = rawBody ? (JSON.parse(rawBody) as Record<string, unknown>) : {};

      if (rpcName === 'peek_next_certificate_numbers') {
        const yy = String(args.p_issue_year_short ?? '26');
        const brand = String(args.p_brand ?? 'parivahan');
        if (brand === 'scrap_route') {
          sendJson(200, {
            certificateNumber: `SR/${yy}/R${seqCertScrapRoute}`,
            scrappingRegNumber: `SR-REG-${seqRegScrapRoute}`,
          });
        } else {
          sendJson(200, {
            certificateNumber: `PS/${yy}/R${seqCertParivahan}`,
            scrappingRegNumber: `REG-C${seqRegParivahan}`,
          });
        }
        return;
      }

      if (rpcName === 'allocate_next_certificate_numbers') {
        const yy = String(args.p_issue_year_short ?? '26');
        const brand = String(args.p_brand ?? 'parivahan');
        if (brand === 'scrap_route') {
          sendJson(200, {
            certificateNumber: `SR/${yy}/R${seqCertScrapRoute++}`,
            scrappingRegNumber: `SR-REG-${seqRegScrapRoute++}`,
          });
        } else {
          sendJson(200, {
            certificateNumber: `PS/${yy}/R${seqCertParivahan++}`,
            scrappingRegNumber: `REG-C${seqRegParivahan++}`,
          });
        }
        return;
      }

      if (rpcName === 'create_credentials_if_absent') {
        const admins = getTable('admins');
        if (admins.has('primary_credentials')) {
          sendJson(200, false);
          return;
        }
        const c = args.p_creds as Record<string, unknown>;
        admins.set('primary_credentials', {
          id: 'primary_credentials',
          maker_username: c.makerUsername,
          maker_password_hash: c.makerPasswordHash,
          main_admin_password_hash: c.mainAdminPasswordHash,
          protected_password_hash: c.protectedPasswordHash,
          delete_password_hash: c.deletePasswordHash,
          session_version: c.sessionVersion ?? 1,
          bootstrapped_at: c.bootstrappedAt,
          updated_at: c.updatedAt,
        });
        sendJson(200, true);
        return;
      }

      if (rpcName === 'create_certificate_atomic') {
        const cert = args.p_certificate as Record<string, unknown>;
        const audit = args.p_audit_log as Record<string, unknown>;
        const certRow = certToRow(cert);
        getTable('certificates').set(String(cert.id), certRow);
        getTable('reserved_certificate_numbers').set(String(cert.certificateNumber), {
          certificate_number: String(cert.certificateNumber),
          certificate_id: String(cert.id),
          reserved_at: String(cert.createdAt),
        });
        getTable('reserved_scrapping_numbers').set(String(cert.scrappingRegNumber), {
          scrapping_reg_number: String(cert.scrappingRegNumber),
          certificate_id: String(cert.id),
          reserved_at: String(cert.createdAt),
        });
        getTable('audit_logs').set(String(audit.id), {
          id: audit.id,
          timestamp: audit.timestamp,
          actor: audit.actor,
          actor_role: audit.actorRole,
          action: audit.action,
          certificate_id: audit.certificateId ?? null,
          certificate_number: audit.certificateNumber ?? null,
        });
        sendJson(200, null);
        return;
      }

      if (rpcName === 'restore_backup_atomic') {
        const snapCerts = (args.p_certificates as Array<Record<string, unknown>>) ?? [];
        const certTbl = getTable('certificates');
        certTbl.clear();
        for (const c of snapCerts) {
          certTbl.set(String(c.id), certToRow(c));
        }
        sendJson(200, snapCerts.length);
        return;
      }

      sendJson(404, { message: `Unhandled mock RPC: ${rpcName}` });
      return;
    }

    // Table REST routes
    if (url.pathname.startsWith('/rest/v1/')) {
      const tableName = url.pathname.slice('/rest/v1/'.length);
      const tbl = getTable(tableName);
      const wantsSingle = (req.headers.accept || '').includes('application/vnd.pgrst.object+json');
      const prefer = String(req.headers.prefer || '');

      if (req.method === 'HEAD' || req.method === 'GET') {
        const allRows = Array.from(tbl.values());
        const filtered = applyFilters(allRows, url.searchParams);
        const headers: Record<string, string> = {};
        if (prefer.includes('count=exact')) {
          headers['Content-Range'] = filtered.length > 0 ? `0-${filtered.length - 1}/${filtered.length}` : '*/0';
        }
        if (req.method === 'HEAD') {
          res.writeHead(200, headers);
          res.end();
          return;
        }
        if (wantsSingle) {
          if (filtered.length === 0) {
            sendJson(406, { code: 'PGRST116', message: 'No rows found' });
            return;
          }
          sendJson(200, filtered[0], headers);
          return;
        }
        sendJson(200, filtered, headers);
        return;
      }

      if (req.method === 'POST') {
        const body = JSON.parse(rawBody) as Record<string, unknown> | Array<Record<string, unknown>>;
        const items = Array.isArray(body) ? body : [body];
        for (const row of items) {
          const pk = String(row.id ?? row.key ?? row.certificate_number ?? row.scrapping_reg_number ?? row.key_hash ?? Math.random());
          tbl.set(pk, row);
        }
        sendJson(201, prefer.includes('return=representation') ? (Array.isArray(body) ? items : items[0]) : undefined);
        return;
      }

      if (req.method === 'PATCH') {
        const patch = JSON.parse(rawBody) as Record<string, unknown>;
        const filtered = applyFilters(Array.from(tbl.values()), url.searchParams);
        for (const row of filtered) {
          Object.assign(row, patch);
        }
        sendJson(200, prefer.includes('return=representation') ? filtered : undefined);
        return;
      }

      if (req.method === 'DELETE') {
        const filtered = applyFilters(Array.from(tbl.values()), url.searchParams);
        for (const row of filtered) {
          const pk = String(row.id ?? row.key ?? row.key_hash ?? '');
          tbl.delete(pk);
        }
        sendJson(200, prefer.includes('return=representation') ? filtered : undefined);
        return;
      }
    }

    sendJson(404, { message: `Unhandled mock route: ${req.method} ${url.pathname}` });
  });

  await new Promise<void>((resolve) => mockServer.listen(0, '127.0.0.1', resolve));
  const addr = mockServer.address();
  if (!addr || typeof addr === 'string') throw new Error('Failed to start mock Supabase server');
  const mockOrigin = `http://127.0.0.1:${addr.port}`;

  try {
    const sbStore = new SupabaseStore({
      url: mockOrigin,
      serviceRoleKey: mockServiceRoleKey,
      schema: 'public',
    });

    // 1. Read-only ping works on empty DB (0 writes)
    const ping = await sbStore.ping();
    assert.equal(ping.ok, true);
    assert.equal(getTable('certificates').size, 0, 'Read-only ping must not write any rows');

    // 2. Sequential peek does not consume values; allocate advances atomically
    const peek1 = await sbStore.peekNextCandidateNumbers('26', 'parivahan');
    const peek2 = await sbStore.peekNextCandidateNumbers('26', 'parivahan');
    assert.equal(peek1.certificateNumber, 'PS/26/R1000001');
    assert.equal(peek2.certificateNumber, 'PS/26/R1000001');
    const alloc1 = await sbStore.allocateNextCertificateNumbers('26', 'parivahan');
    const alloc2 = await sbStore.allocateNextCertificateNumbers('26', 'parivahan');
    assert.equal(alloc1.certificateNumber, 'PS/26/R1000001');
    assert.equal(alloc2.certificateNumber, 'PS/26/R1000002');
    const srAlloc = await sbStore.allocateNextCertificateNumbers('26', 'scrap_route');
    assert.equal(srAlloc.certificateNumber, 'SR/26/R1000001');
    assert.equal(srAlloc.scrappingRegNumber, 'SR-REG-100001');

    // 3. Atomic createCredentialsIfAbsent creates once and NEVER overwrites an existing valid row
    const firstCreate = await sbStore.createCredentialsIfAbsent({
      makerUsername: 'pscrappers',
      makerPasswordHash: 'scrypt$00112233445566778899aabbccddeeff$' + 'a'.repeat(128),
      mainAdminPasswordHash: 'scrypt$00112233445566778899aabbccddeeff$' + 'b'.repeat(128),
      protectedPasswordHash: 'scrypt$00112233445566778899aabbccddeeff$' + 'c'.repeat(128),
      deletePasswordHash: 'scrypt$00112233445566778899aabbccddeeff$' + 'd'.repeat(128),
      sessionVersion: 1,
      bootstrappedAt: '2026-12-20T00:00:00.000Z',
      updatedAt: '2026-12-20T00:00:00.000Z',
    });
    assert.equal(firstCreate, true, 'First createCredentialsIfAbsent should succeed');

    const overwriteAttempt = await sbStore.createCredentialsIfAbsent({
      makerUsername: 'attacker_overwrite',
      makerPasswordHash: 'scrypt$ffeeddccbbaa99887766554433221100$' + 'f'.repeat(128),
      mainAdminPasswordHash: 'scrypt$ffeeddccbbaa99887766554433221100$' + 'f'.repeat(128),
      protectedPasswordHash: 'scrypt$ffeeddccbbaa99887766554433221100$' + 'f'.repeat(128),
      deletePasswordHash: 'scrypt$ffeeddccbbaa99887766554433221100$' + 'f'.repeat(128),
      sessionVersion: 99,
      bootstrappedAt: '2026-12-20T01:00:00.000Z',
      updatedAt: '2026-12-20T01:00:00.000Z',
    });
    assert.equal(overwriteAttempt, false, 'Second createCredentialsIfAbsent must never overwrite existing DB credentials');
    const keptCreds = await sbStore.getCredentials();
    assert.equal(keptCreds?.makerUsername, 'pscrappers', 'Existing Supabase credentials must remain intact');

    // 4. Create 6 certificates atomically via create_certificate_atomic RPC
    const makeCert = (i: number) => ({
      id: `00000000-0000-4000-8000-00000000000${i}`,
      brand: 'parivahan' as const,
      certificateNumber: `PS/26/R100000${i}`,
      scrappingRegNumber: `REG-C10000${i}`,
      status: 'ACTIVE' as const,
      version: 1,
      issueDate: '2026-12-20',
      handoverDate: '2026-12-19',
      ownerName: `Supabase Test Owner ${i}`,
      ownerAddress: `Plot ${i}, Industrial Area, Gurugram`,
      idProofType: '' as const,
      idProofNumber: '',
      vehicleRegNumber: `HR26AB100${i}`,
      normalizedVehicleRegNumber: `HR26AB100${i}`,
      make: 'Hero MotoCorp',
      model: 'Splendor',
      manufactureYear: 2011,
      chassisNumber: `MAT600000000000${i}`,
      engineNumber: `475IDI00000${i}`,
      unhideChassisEngine: false,
      rtoAuthority: 'RTO Gurugram',
      facilityName: 'Parivahan Scrappers Authorized RVSF',
      facilityRvsfCode: 'RVSF-IND-2026-001',
      facilityAddress: 'Industrial Area Phase II',
      remarks: 'Mock Supabase test record',
      hashVersion: 2 as const,
      canonicalHash: `hash_${i}`,
      qrToken: `token_${i}`,
      createdAt: `2026-12-20T01:0${i}:00.000Z`,
      updatedAt: `2026-12-20T01:0${i}:00.000Z`,
      createdBy: 'maker_operator',
      createdByRole: 'maker' as const,
      versionHistory: [],
      driveSyncStatus: 'NOT_CONFIGURED' as const,
    });

    for (let i = 1; i <= 6; i++) {
      await sbStore.createCertificateAtomic({
        certificate: makeCert(i),
        idempotencyKey: `sb_idemp_${i}`,
        auditLog: {
          id: `aud_mock_${i}`,
          timestamp: `2026-12-20T01:0${i}:00.000Z`,
          actor: 'maker_operator',
          actorRole: 'maker',
          action: 'CERTIFICATE_CREATED',
          certificateId: `00000000-0000-4000-8000-00000000000${i}`,
          certificateNumber: `PS/26/R100000${i}`,
        },
      });
    }

    // 5. Recent-5, audit logs & reserved counts
    const recent = await sbStore.getRecentActiveCertificates(5);
    assert.equal(recent.length, 5);
    assert.equal(recent[0].id, '00000000-0000-4000-8000-000000000006');
    const logs = await sbStore.getAuditLogs(10);
    assert.equal(logs.length, 6);
    const counts = await sbStore.getReservedCounts();
    assert.equal(counts.certCount, 6);
    assert.equal(counts.regCount, 6);

    // 6. Backup stores metadata in database_backups and gzipped payload in database_backup_chunks
    const snap = await sbStore.createBackup('Main Core Admin', 'MANUAL');
    const rawMetaRow = getTable('database_backups').get(snap.id);
    assert.ok(rawMetaRow, 'Backup metadata row must exist');
    assert.equal('payload_json' in rawMetaRow, false, 'Metadata row must NOT embed raw payload_json');
    assert.ok(getTable('database_backup_chunks').size >= 1, 'Expected gzipped backup chunk row');

    const listedBackups = await sbStore.listBackups();
    assert.equal(listedBackups.length, 1);
    assert.equal(listedBackups[0].id, snap.id);

    const downloaded = await sbStore.getBackupDownload(snap.id);
    assert.equal(downloaded.sha256Checksum, snap.sha256Checksum);
    const parsedDownload = JSON.parse(downloaded.payloadJson) as { certificates: unknown[] };
    assert.equal(parsedDownload.certificates.length, 6);

    // 7. Add 7th cert after backup, dry-run, restore, verify rollback + reserved-number permanence
    await sbStore.createCertificateAtomic({
      certificate: makeCert(7),
      idempotencyKey: 'sb_idemp_7',
      auditLog: {
        id: 'aud_mock_7',
        timestamp: '2026-12-20T01:07:00.000Z',
        actor: 'maker_operator',
        actorRole: 'maker',
        action: 'CERTIFICATE_CREATED',
        certificateId: '00000000-0000-4000-8000-000000000007',
        certificateNumber: 'PS/26/R1000007',
      },
    });
    assert.equal(getTable('certificates').size, 7);

    const dryRun = await sbStore.dryRunRestoreBackup(snap.id);
    assert.equal(dryRun.checksumValid, true);
    assert.equal(dryRun.certificatesOnlyInCurrent, 1);

    const restored = await sbStore.restoreBackup(snap.id, 'Main Core Admin');
    assert.equal(restored.restoredCount, 6);
    assert.ok(restored.safetyBackupId.startsWith('bkp_'));
    assert.equal(getTable('certificates').size, 6, 'Superseded 7th certificate must be removed on restore');
    assert.equal(
      await sbStore.isCertNumberReserved('PS/26/R1000007'),
      true,
      'Superseded certificate number must remain permanently reserved after Supabase restore'
    );
    assert.equal(
      await sbStore.isScrappingRegReserved('REG-C100007'),
      true,
      'Superseded registration number must remain permanently reserved after Supabase restore'
    );
  } finally {
    await new Promise<void>((resolve) => mockServer.close(() => resolve()));
  }
}

async function runEnvManagedAuthTests(): Promise<void> {
  const crypto = await import('node:crypto');
  const { hashPassword } = await import('../src/server/crypto.js');
  const { resetStoreForTesting } = await import('../src/server/store.js');

  const savedEnv = {
    ADMIN_USERNAME: process.env.ADMIN_USERNAME,
    ADMIN_PASSWORD: process.env.ADMIN_PASSWORD,
    MAIN_ADMIN_PASSWORD: process.env.MAIN_ADMIN_PASSWORD,
    ADMIN_PROTECTED_PASSWORD: process.env.ADMIN_PROTECTED_PASSWORD,
    ADMIN_DELETE_PASSWORD: process.env.ADMIN_DELETE_PASSWORD,
    ADMIN_SESSION_SECRET: process.env.ADMIN_SESSION_SECRET,
  };

  // Generate ephemeral runtime-only test credentials (never stored or hardcoded)
  const makerPass = `Maker@${crypto.randomBytes(6).toString('hex')}`;
  const adminPass = `Admin@${crypto.randomBytes(6).toString('hex')}`;
  const protectedPass = `Prot@${crypto.randomBytes(6).toString('hex')}`;
  const sessionSecret = crypto.randomBytes(32).toString('hex');

  // Verify quoted salted scrypt env var AND omitted ADMIN_USERNAME fallback to user-pscrappers
  delete process.env.ADMIN_USERNAME;
  process.env.ADMIN_PASSWORD = `"${hashPassword(makerPass)}"`;
  process.env.MAIN_ADMIN_PASSWORD = hashPassword(adminPass);
  process.env.ADMIN_PROTECTED_PASSWORD = hashPassword(protectedPass);
  process.env.ADMIN_DELETE_PASSWORD = hashPassword(protectedPass);
  process.env.ADMIN_SESSION_SECRET = sessionSecret;
  resetStoreForTesting();

  const envApp = createApiApp();
  const envServer = http.createServer(envApp);
  await new Promise<void>((resolve) => envServer.listen(0, '127.0.0.1', resolve));
  const addr = envServer.address();
  if (!addr || typeof addr === 'string') throw new Error('Failed to bind env auth test server');
  const origin = `http://127.0.0.1:${addr.port}`;

  try {
    // Status reports envConfigured=true, requiresBootstrap=false, and leaks zero secrets
    const statusRes = await fetch(`${origin}/api/auth/status`);
    assert.equal(statusRes.status, 200);
    const statusText = await statusRes.text();
    assert.equal(statusText.includes(makerPass), false);
    assert.equal(statusText.includes(adminPass), false);
    assert.equal(statusText.includes(sessionSecret), false);
    assert.equal(statusText.includes('scrypt$'), false);
    const statusJson = JSON.parse(statusText) as Record<string, unknown>;
    assert.equal(statusJson.envConfigured, true);
    assert.equal(statusJson.requiresBootstrap, false);

    // Bootstrap is strictly blocked when env passwords are set
    const bootRes = await fetch(`${origin}/api/auth/bootstrap`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
      body: JSON.stringify({
        makerUsername: 'attacker',
        makerPassword: 'Password1234',
        mainAdminPassword: 'Password1234',
        protectedPassword: 'Password1234',
      }),
    });
    assert.equal(bootRes.status, 403);

    // Maker login succeeds with user-pscrappers and quoted salted scrypt env hash (one-time bootstrap into DB)
    const makerRes = await fetch(`${origin}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
      body: JSON.stringify({ username: 'user-pscrappers', password: makerPass }),
    });
    assert.equal(makerRes.status, 200);
    const setCookieHeader = makerRes.headers.get('set-cookie') || '';
    assert.ok(setCookieHeader.includes('HttpOnly'), 'Session cookie must set HttpOnly');
    assert.ok(setCookieHeader.includes('Secure'), 'Session cookie must set Secure');
    assert.ok(setCookieHeader.includes('SameSite=None'), 'Session cookie must set SameSite=None');
    const makerJson = (await makerRes.json()) as { token: string; session: { username: string; role: string } };
    assert.equal(makerJson.session.username, 'user-pscrappers');
    assert.equal(makerJson.session.role, 'maker');

    // Maker is blocked from Admin routes
    const forbiddenAdmin = await fetch(`${origin}/api/admin/certificates`, {
      headers: { Authorization: `Bearer ${makerJson.token}` },
    });
    assert.equal(forbiddenAdmin.status, 403);

    // Main Core Admin unlock succeeds with separate env password (bootstrapped into DB)
    const adminRes = await fetch(`${origin}/api/auth/admin-unlock`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
      body: JSON.stringify({ password: adminPass }),
    });
    assert.equal(adminRes.status, 200);
    const adminJson = (await adminRes.json()) as { token: string };

    // CRITICAL PRECEDENCE CHECK: Changing ADMIN_PASSWORD, ADMIN_USERNAME, AND MAIN_ADMIN_PASSWORD in env
    // AFTER database credentials exist MUST NOT overwrite or override DB credentials for EITHER account!
    const staleEnvPassword = `StaleEnv@${crypto.randomBytes(6).toString('hex')}`;
    const staleAdminEnvPassword = `StaleAdmin@${crypto.randomBytes(6).toString('hex')}`;
    process.env.ADMIN_USERNAME = 'stale_wrong_username';
    process.env.ADMIN_PASSWORD = hashPassword(staleEnvPassword);
    process.env.MAIN_ADMIN_PASSWORD = hashPassword(staleAdminEnvPassword);

    // Existing DB Maker credentials (user-pscrappers + makerPass) STILL succeed!
    const stillValidMaker = await fetch(`${origin}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
      body: JSON.stringify({ username: 'user-pscrappers', password: makerPass }),
    });
    assert.equal(
      stillValidMaker.status,
      200,
      'Database Maker credentials must remain authoritative even when stale ADMIN_PASSWORD/ADMIN_USERNAME env vars exist'
    );

    // Stale env Maker password MUST be rejected
    const staleRejected = await fetch(`${origin}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
      body: JSON.stringify({ username: 'user-pscrappers', password: staleEnvPassword }),
    });
    assert.equal(staleRejected.status, 401, 'Stale env ADMIN_PASSWORD must not authenticate once DB credentials exist');

    // Existing DB Main Core Admin credentials STILL succeed and stale MAIN_ADMIN_PASSWORD is rejected!
    const stillValidAdmin = await fetch(`${origin}/api/auth/admin-unlock`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
      body: JSON.stringify({ password: adminPass }),
    });
    assert.equal(
      stillValidAdmin.status,
      200,
      'Database Main Core Admin credentials must remain authoritative even when stale MAIN_ADMIN_PASSWORD env var exists'
    );

    const staleAdminRejected = await fetch(`${origin}/api/auth/admin-unlock`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
      body: JSON.stringify({ password: staleAdminEnvPassword }),
    });
    assert.equal(
      staleAdminRejected.status,
      401,
      'Stale env MAIN_ADMIN_PASSWORD must not authenticate once DB credentials exist'
    );

    // Rotating Maker password via /api/admin/rotate-maker-password succeeds EVEN WITH stale env vars
    const rotatedMakerPass = `FreshMaker@${crypto.randomBytes(6).toString('hex')}`;
    const rotMaker = await fetch(`${origin}/api/admin/rotate-maker-password`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'XMLHttpRequest',
        Authorization: `Bearer ${adminJson.token}`,
      },
      body: JSON.stringify({ currentMainPassword: adminPass, newMakerPassword: rotatedMakerPass }),
    });
    assert.equal(rotMaker.status, 200);
    const rotMakerJson = (await rotMaker.json()) as { token: string };

    const invalidatedMaker = await fetch(`${origin}/api/certificates/recent`, {
      headers: { Authorization: `Bearer ${makerJson.token}` },
    });
    assert.equal(invalidatedMaker.status, 401, 'Rotating Maker password in DB must invalidate prior Maker sessions');

    // Rotating Main Core Admin password via /api/admin/rotate-passwords succeeds EVEN WITH stale MAIN_ADMIN_PASSWORD in env
    const rotatedAdminPass = `FreshAdmin@${crypto.randomBytes(6).toString('hex')}`;
    const rotAdmin = await fetch(`${origin}/api/admin/rotate-passwords`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'XMLHttpRequest',
        Authorization: `Bearer ${rotMakerJson.token}`,
      },
      body: JSON.stringify({ currentMainPassword: adminPass, newMainAdminPassword: rotatedAdminPass }),
    });
    assert.equal(rotAdmin.status, 200, 'Main Core Admin password rotation must update DB even if stale env vars exist');

    // Old Main Core Admin password fails; new Main Core Admin password succeeds + accesses settings + logout + re-login
    const oldAdminFails = await fetch(`${origin}/api/auth/admin-unlock`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
      body: JSON.stringify({ password: adminPass }),
    });
    assert.equal(oldAdminFails.status, 401);

    const newAdminLogin = await fetch(`${origin}/api/auth/admin-unlock`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
      body: JSON.stringify({ password: rotatedAdminPass }),
    });
    assert.equal(newAdminLogin.status, 200);
    const newAdminToken = ((await newAdminLogin.json()) as { token: string }).token;

    const settingsRes = await fetch(`${origin}/api/admin/settings`, {
      headers: { Authorization: `Bearer ${newAdminToken}` },
    });
    assert.equal(settingsRes.status, 200);

    const adminLogout = await fetch(`${origin}/api/auth/logout`, {
      method: 'POST',
      headers: { 'X-Requested-With': 'XMLHttpRequest', Authorization: `Bearer ${newAdminToken}` },
    });
    assert.equal(adminLogout.status, 200);

    const adminRelogin = await fetch(`${origin}/api/auth/admin-unlock`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
      body: JSON.stringify({ password: rotatedAdminPass }),
    });
    assert.equal(adminRelogin.status, 200, 'Main Core Admin re-login after logout must succeed');

    // Maker login with user-pscrappers + newly rotated password -> dashboard -> logout -> re-login
    const newMakerLogin = await fetch(`${origin}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
      body: JSON.stringify({ username: 'user-pscrappers', password: rotatedMakerPass }),
    });
    assert.equal(newMakerLogin.status, 200, 'Login with newly rotated DB Maker password must succeed');
    const freshMakerToken = ((await newMakerLogin.json()) as { token: string }).token;

    const makerDash = await fetch(`${origin}/api/certificates/recent`, {
      headers: { Authorization: `Bearer ${freshMakerToken}` },
    });
    assert.equal(makerDash.status, 200);

    const makerLogout = await fetch(`${origin}/api/auth/logout`, {
      method: 'POST',
      headers: { 'X-Requested-With': 'XMLHttpRequest', Authorization: `Bearer ${freshMakerToken}` },
    });
    assert.equal(makerLogout.status, 200);

    const makerRelogin = await fetch(`${origin}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
      body: JSON.stringify({ username: 'user-pscrappers', password: rotatedMakerPass }),
    });
    assert.equal(makerRelogin.status, 200, 'Maker re-login after logout must succeed');
  } finally {
    await new Promise<void>((resolve) => envServer.close(() => resolve()));
    for (const [k, v] of Object.entries(savedEnv)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    resetStoreForTesting();
  }
}

async function runSecurityControlsTests(baseUrl: string): Promise<void> {
  // 1. CSRF rejection when POST lacks X-Requested-With and has mismatched Origin
  const csrfBlocked = await fetch(`${baseUrl}/api/auth/login`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Origin: 'https://untrusted-site.example',
    },
    body: JSON.stringify({ username: 'pscrappers', password: 'InvalidPassword1' }),
  });
  assert.equal(csrfBlocked.status, 403, 'Cross-site POST without X-Requested-With must be rejected with 403');

  // 2. Login rate limiting triggers HTTP 429 lockout after 5 consecutive failures
  const rateTestUser = 'ratelimit-probe-user';
  for (let i = 0; i < 5; i++) {
    const attempt = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
      body: JSON.stringify({ username: rateTestUser, password: `WrongPass_${i}` }),
    });
    assert.equal(attempt.status, 401);
  }
  const lockedAttempt = await fetch(`${baseUrl}/api/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
    body: JSON.stringify({ username: rateTestUser, password: 'WrongPass_6' }),
  });
  assert.equal(lockedAttempt.status, 429, '6th failed login attempt must trigger HTTP 429 rate-limit lockout');
}

async function runProductionGuardTests(): Promise<void> {
  const { resetStoreForTesting } = await import('../src/server/store.js');
  const saved = {
    VERCEL: process.env.VERCEL,
    REQUIRE_SUPABASE: process.env.REQUIRE_SUPABASE,
    SUPABASE_URL: process.env.SUPABASE_URL,
    SUPABASE_SERVICE_ROLE_KEY: process.env.SUPABASE_SERVICE_ROLE_KEY,
  };

  process.env.VERCEL = '1';
  process.env.REQUIRE_SUPABASE = 'true';
  delete process.env.SUPABASE_URL;
  delete process.env.SUPABASE_SERVICE_ROLE_KEY;
  resetStoreForTesting();

  const prodApp = createApiApp();
  const prodServer = http.createServer(prodApp);
  await new Promise<void>((resolve) => prodServer.listen(0, '127.0.0.1', resolve));
  const addr = prodServer.address();
  if (!addr || typeof addr === 'string') throw new Error('Failed to bind prod guard server');
  const origin = `http://127.0.0.1:${addr.port}`;

  try {
    const health = await fetch(`${origin}/api/health`);
    assert.equal(health.status, 503);
    const healthJson = (await health.json()) as {
      storageMode: string;
      databaseConnected: boolean;
      missingDatabaseEnvVars: string[];
    };
    assert.equal(healthJson.storageMode, 'supabase_unconfigured');
    assert.equal(healthJson.databaseConnected, false);
    assert.deepEqual(healthJson.missingDatabaseEnvVars, [
      'SUPABASE_URL',
      'SUPABASE_SERVICE_ROLE_KEY',
    ]);
  } finally {
    await new Promise<void>((resolve) => prodServer.close(() => resolve()));
    for (const [k, v] of Object.entries(saved)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    resetStoreForTesting();
  }
}

async function runMakerOnlyRotationTests(): Promise<void> {
  const crypto = await import('node:crypto');
  const { getStore, resetStoreForTesting } = await import('../src/server/store.js');
  resetStoreForTesting();

  const rotApp = createApiApp();
  const rotServer = http.createServer(rotApp);
  await new Promise<void>((resolve) => rotServer.listen(0, '127.0.0.1', resolve));
  const addr = rotServer.address();
  if (!addr || typeof addr === 'string') throw new Error('Failed to bind rotation test server');
  const origin = `http://127.0.0.1:${addr.port}`;

  const oldMakerPass = `OldMaker@${crypto.randomBytes(4).toString('hex')}`;
  const newMakerPass = `NewMaker@${crypto.randomBytes(4).toString('hex')}`;
  const mainAdminPass = `MainAdmin@${crypto.randomBytes(6).toString('hex')}`;
  const protectedPass = `Protected@${crypto.randomBytes(6).toString('hex')}`;

  try {
    // 1. Bootstrap primary_credentials with makerUsername = pscrappers
    const bootRes = await fetch(`${origin}/api/auth/bootstrap`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
      body: JSON.stringify({
        makerUsername: 'pscrappers',
        makerPassword: oldMakerPass,
        mainAdminPassword: mainAdminPass,
        protectedPassword: protectedPass,
      }),
    });
    assert.equal(bootRes.status, 201);

    const beforeCreds = await getStore().getCredentials();
    assert.ok(beforeCreds);
    assert.equal(beforeCreds.makerUsername, 'pscrappers');

    // 2. Old Maker login succeeds before rotation; new password fails before rotation
    const preLoginOk = await fetch(`${origin}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
      body: JSON.stringify({ username: 'pscrappers', password: oldMakerPass }),
    });
    assert.equal(preLoginOk.status, 200);
    const oldMakerToken = ((await preLoginOk.json()) as { token: string }).token;

    const preLoginMismatch = await fetch(`${origin}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
      body: JSON.stringify({ username: 'pscrappers', password: newMakerPass }),
    });
    assert.equal(preLoginMismatch.status, 401);

    // 3. Unlock Main Core Admin and verify wrong admin password is rejected on rotation
    const adminUnlock = await fetch(`${origin}/api/auth/admin-unlock`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
      body: JSON.stringify({ password: mainAdminPass }),
    });
    assert.equal(adminUnlock.status, 200);
    const adminToken = ((await adminUnlock.json()) as { token: string }).token;

    const deniedRot = await fetch(`${origin}/api/admin/rotate-maker-password`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'XMLHttpRequest',
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({ currentMainPassword: 'WrongMainPassword', newMakerPassword: newMakerPass }),
    });
    assert.equal(deniedRot.status, 403);

    // 4. Rotate ONLY Maker password via dedicated endpoint
    const okRot = await fetch(`${origin}/api/admin/rotate-maker-password`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'XMLHttpRequest',
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({ currentMainPassword: mainAdminPass, newMakerPassword: newMakerPass }),
    });
    assert.equal(okRot.status, 200);
    const rotBody = (await okRot.json()) as { makerUsername: string; token: string };
    assert.equal(rotBody.makerUsername, 'pscrappers');

    // 5. Confirm ONLY makerPasswordHash, sessionVersion, and updatedAt changed
    const afterCreds = await getStore().getCredentials();
    assert.ok(afterCreds);
    assert.equal(afterCreds.makerUsername, 'pscrappers');
    assert.equal(afterCreds.mainAdminPasswordHash, beforeCreds.mainAdminPasswordHash);
    assert.equal(afterCreds.protectedPasswordHash, beforeCreds.protectedPasswordHash);
    assert.equal(afterCreds.deletePasswordHash, beforeCreds.deletePasswordHash);
    assert.equal(afterCreds.bootstrappedAt, beforeCreds.bootstrappedAt);
    assert.notEqual(afterCreds.makerPasswordHash, beforeCreds.makerPasswordHash);
    assert.equal(afterCreds.sessionVersion, beforeCreds.sessionVersion + 1);

    // 6. Old Maker session invalidated, old password rejected, new Maker login succeeds, Main Core Admin unchanged
    const oldSessionCheck = await fetch(`${origin}/api/certificates/recent`, {
      headers: { Authorization: `Bearer ${oldMakerToken}` },
    });
    assert.equal(oldSessionCheck.status, 401);

    const oldPassLogin = await fetch(`${origin}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
      body: JSON.stringify({ username: 'pscrappers', password: oldMakerPass }),
    });
    assert.equal(oldPassLogin.status, 401);

    const newPassLogin = await fetch(`${origin}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
      body: JSON.stringify({ username: 'pscrappers', password: newMakerPass }),
    });
    assert.equal(newPassLogin.status, 200);
    const newMakerJson = (await newPassLogin.json()) as { session: { username: string; role: string } };
    assert.equal(newMakerJson.session.username, 'pscrappers');
    assert.equal(newMakerJson.session.role, 'maker');

    const adminStillWorks = await fetch(`${origin}/api/auth/admin-unlock`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
      body: JSON.stringify({ password: mainAdminPass }),
    });
    assert.equal(adminStillWorks.status, 200);
  } finally {
    await new Promise<void>((resolve) => rotServer.close(() => resolve()));
    resetStoreForTesting();
  }
}

async function runMakerEditDeleteAndVerifyTests(): Promise<void> {
  const crypto = await import('node:crypto');
  const { resetStoreForTesting } = await import('../src/server/store.js');
  resetStoreForTesting();

  const app = createApiApp();
  const srv = http.createServer(app);
  await new Promise<void>((resolve) => srv.listen(0, '127.0.0.1', resolve));
  const addr = srv.address();
  if (!addr || typeof addr === 'string') throw new Error('Failed to bind Maker edit/delete test server');
  const origin = `http://127.0.0.1:${addr.port}`;

  const makerPass = `MakerEdit@${crypto.randomBytes(4).toString('hex')}`;
  const mainAdminPass = `AdminEdit@${crypto.randomBytes(4).toString('hex')}`;
  const protectedPass = `ProtEdit@${crypto.randomBytes(4).toString('hex')}`;

  async function callApi(
    path: string,
    opts: { method?: string; token?: string; body?: unknown; skipCsrf?: boolean; headers?: Record<string, string> } = {}
  ) {
    const headers: Record<string, string> = { ...(opts.headers ?? {}) };
    if (!opts.skipCsrf) headers['X-Requested-With'] = 'XMLHttpRequest';
    if (opts.body !== undefined) headers['Content-Type'] = 'application/json';
    if (opts.token) headers['Authorization'] = `Bearer ${opts.token}`;
    const res = await fetch(`${origin}${path}`, {
      method: opts.method ?? 'GET',
      headers,
      body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
    });
    const json = (await res.json()) as Record<string, unknown>;
    return { status: res.status, json };
  }

  try {
    // 1. Bootstrap & log in as Maker
    const boot = await callApi('/api/auth/bootstrap', {
      method: 'POST',
      body: {
        makerUsername: 'pscrappers',
        makerPassword: makerPass,
        mainAdminPassword: mainAdminPass,
        protectedPassword: protectedPass,
      },
    });
    assert.equal(boot.status, 201);

    const login = await callApi('/api/auth/login', {
      method: 'POST',
      body: { username: 'pscrappers', password: makerPass },
    });
    assert.equal(login.status, 200);
    const makerToken = String(login.json.token);

    const adminUnlock = await callApi('/api/auth/admin-unlock', {
      method: 'POST',
      body: { password: mainAdminPass },
    });
    assert.equal(adminUnlock.status, 200);
    const adminToken = String(adminUnlock.json.token);

    // 2. Create 6 certificates (1..5 omit rtoAuthority; #6 simulates an existing legacy record with rtoAuthority)
    const created: Array<Record<string, unknown>> = [];
    for (let i = 1; i <= 6; i++) {
      const res = await callApi('/api/certificates', {
        method: 'POST',
        token: makerToken,
        headers: { 'Idempotency-Key': `maker_ed_cert_${i}` },
        body: {
          issueDate: '2026-11-27',
          handoverDate: '2026-11-26',
          ownerName: `Maker Owner ${i}`,
          ownerAddress: i % 2 === 0 ? `Sector ${i}, Faridabad` : '',
          vehicleRegNumber: `HR51AB200${i}`,
          make: 'Maruti Suzuki',
          model: 'Alto K10',
          manufactureYear: 2011,
          chassisNumber: `MA3EJKD1S0098765${i}`,
          engineNumber: `K10BN654321${i}`,
          unhideChassisEngine: false,
          ...(i === 6 ? { rtoAuthority: 'Legacy RTO Faridabad (HR-51)' } : {}),
          remarks: 'Test record',
        },
      });
      assert.equal(res.status, 201);
      created.push(res.json.certificate as Record<string, unknown>);
      // Small delay so createdAt ordering is strictly deterministic across all 6 records
      await new Promise((r) => setTimeout(r, 5));
    }

    const oldestCert = created[0]; // outside Maker latest-5
    const recentNoRtoCert = created[4]; // within Maker latest-5, no RTO
    const recentLegacyRtoCert = created[5]; // within Maker latest-5, has legacy RTO

    // 3. Public verification succeeds for BOTH RTO-free certificate and legacy-RTO certificate, and fails cleanly for invalid cert
    const verifyNoRto = await callApi(
      `/api/verify?certificateNumber=${encodeURIComponent(String(recentNoRtoCert.certificateNumber))}&token=${encodeURIComponent(String(recentNoRtoCert.qrToken))}`
    );
    assert.equal(verifyNoRto.status, 200);
    assert.equal(verifyNoRto.json.found, true);
    assert.equal(verifyNoRto.json.verified, true);
    assert.equal(verifyNoRto.json.integrityMatch, true);

    const verifyLegacyRto = await callApi(
      `/api/verify?certificateNumber=${encodeURIComponent(String(recentLegacyRtoCert.certificateNumber))}&token=${encodeURIComponent(String(recentLegacyRtoCert.qrToken))}`
    );
    assert.equal(verifyLegacyRto.status, 200);
    assert.equal(verifyLegacyRto.json.found, true);
    assert.equal(verifyLegacyRto.json.verified, true);
    assert.equal(verifyLegacyRto.json.integrityMatch, true);

    const verifyInvalid = await callApi('/api/verify?certificateNumber=PS%2F26%2FR0000000');
    assert.equal(verifyInvalid.status, 404);
    assert.equal(verifyInvalid.json.found, false);
    assert.equal(verifyInvalid.json.verified, false);
    assert.equal(verifyInvalid.json.integrityMatch, false);

    // 4. Unauthenticated public users are strictly rejected on PUT and DELETE
    const unauthPut = await callApi(`/api/certificates/${recentNoRtoCert.id}`, {
      method: 'PUT',
      body: { ownerName: 'Hacked Owner' },
    });
    assert.equal(unauthPut.status, 401, 'Unauthenticated PUT /api/certificates/:id must return 401');

    const unauthDelete = await callApi(`/api/certificates/${recentNoRtoCert.id}`, {
      method: 'DELETE',
    });
    assert.equal(unauthDelete.status, 401, 'Unauthenticated DELETE /api/certificates/:id must return 401');

    const csrfBlockedDelete = await callApi(`/api/certificates/${recentNoRtoCert.id}`, {
      method: 'DELETE',
      skipCsrf: true,
      headers: { Origin: 'https://evil.example' },
    });
    assert.equal(csrfBlockedDelete.status, 403, 'Cross-site DELETE without CSRF header must return 403');

    // 5. Maker cannot edit or delete older certificates outside latest-5 scope (403)
    const makerEditOld = await callApi(`/api/certificates/${oldestCert.id}`, {
      method: 'PUT',
      token: makerToken,
      body: { ownerName: 'Should Fail' },
    });
    assert.equal(makerEditOld.status, 403, 'Maker must receive 403 when editing outside latest-5');

    const makerDeleteOld = await callApi(`/api/certificates/${oldestCert.id}`, {
      method: 'DELETE',
      token: makerToken,
    });
    assert.equal(makerDeleteOld.status, 403, 'Maker must receive 403 when deleting outside latest-5');

    // 6. Authenticated Maker edits a recent certificate (and legacy-RTO certificate) cleanly without password re-entry
    const makerEdit = await callApi(`/api/certificates/${recentLegacyRtoCert.id}`, {
      method: 'PUT',
      token: makerToken,
      body: {
        ownerName: 'Corrected Maker Owner 6',
        vehicleRegNumber: 'HR51AB9996',
        reason: 'Corrected typo in owner name and registration number',
      },
    });
    assert.equal(makerEdit.status, 200);
    const updatedCert = makerEdit.json.certificate as Record<string, unknown>;
    assert.equal(updatedCert.certificateNumber, recentLegacyRtoCert.certificateNumber, 'Certificate number must be preserved');
    assert.equal(updatedCert.scrappingRegNumber, recentLegacyRtoCert.scrappingRegNumber, 'Scrapping reg number must be preserved');
    assert.equal(updatedCert.ownerName, 'Corrected Maker Owner 6');
    assert.equal(updatedCert.vehicleRegNumber, 'HR51AB9996');
    assert.equal(updatedCert.version, 2);
    assert.equal((updatedCert.versionHistory as unknown[]).length, 1);
    assert.notEqual(updatedCert.canonicalHash, recentLegacyRtoCert.canonicalHash);
    assert.notEqual(updatedCert.qrToken, recentLegacyRtoCert.qrToken);

    // Public verification passes with the updated certificate and rotated QR token
    const verifyAfterEdit = await callApi(
      `/api/verify?certificateNumber=${encodeURIComponent(String(updatedCert.certificateNumber))}&token=${encodeURIComponent(String(updatedCert.qrToken))}`
    );
    assert.equal(verifyAfterEdit.status, 200);
    assert.equal(verifyAfterEdit.json.verified, true);
    assert.equal(verifyAfterEdit.json.integrityMatch, true);
    assert.equal(verifyAfterEdit.json.tokenMatch, true);
    assert.equal(verifyAfterEdit.json.ownerName, 'Corrected Maker Owner 6');

    // 7. Authenticated Maker deletes a recent certificate WITHOUT password re-entry
    const makerDel = await callApi(`/api/certificates/${recentNoRtoCert.id}`, {
      method: 'DELETE',
      token: makerToken,
    });
    assert.equal(makerDel.status, 200);
    assert.equal(makerDel.json.success, true);
    assert.equal(makerDel.json.deletedId, recentNoRtoCert.id);
    assert.equal(makerDel.json.certificateNumber, recentNoRtoCert.certificateNumber);
    assert.equal(makerDel.json.deletedBy, 'pscrappers');
    assert.ok(typeof makerDel.json.deletedAt === 'string' && makerDel.json.deletedAt.length > 0);

    // Confirm record is SOFT_DELETED in admin registry (preserving auditability & number reservations)
    const adminCheckDeleted = await callApi(
      `/api/admin/certificates?search=${encodeURIComponent(String(recentNoRtoCert.certificateNumber))}&status=SOFT_DELETED`,
      { token: adminToken }
    );
    assert.equal(adminCheckDeleted.status, 200);
    assert.equal(adminCheckDeleted.json.total, 1, 'Maker-deleted certificate should remain soft-deleted in admin ledger');

    // Deleted certificate no longer appears in Maker's recent list or passes public verification
    const recentAfterDel = await callApi('/api/certificates/recent', { token: makerToken });
    assert.equal(recentAfterDel.status, 200);
    const recentIds = (recentAfterDel.json.certificates as Array<Record<string, unknown>>).map((c) => String(c.id));
    assert.equal(recentIds.includes(String(recentNoRtoCert.id)), false, 'Deleted cert must not appear in recent list');

    const verifyDeleted = await callApi(
      `/api/verify?certificateNumber=${encodeURIComponent(String(recentNoRtoCert.certificateNumber))}`
    );
    assert.equal(verifyDeleted.status, 200);
    assert.equal(verifyDeleted.json.found, true, 'Archived certificate remains publicly searchable');
    assert.equal(verifyDeleted.json.verified, false, 'Archived certificate must NEVER return VERIFIED');
    assert.equal(verifyDeleted.json.status, 'SOFT_DELETED', 'Archived status must be clearly identified');

    // Verify audit logs captured both CERTIFICATE_EDITED and CERTIFICATE_SOFT_DELETED
    const auditLogs = await callApi('/api/admin/audit-logs?limit=25', { token: adminToken });
    assert.equal(auditLogs.status, 200);
    const actions = (auditLogs.json.logs as Array<Record<string, unknown>>).map((l) => String(l.action));
    assert.ok(actions.includes('CERTIFICATE_EDITED'), 'Audit log must record Maker edit');
    assert.ok(actions.includes('CERTIFICATE_SOFT_DELETED'), 'Audit log must record Maker soft delete');
  } finally {
    await new Promise<void>((resolve) => srv.close(() => resolve()));
    resetStoreForTesting();
  }
}

async function runAuthDiagnosticsTests(): Promise<void> {
  const crypto = await import('node:crypto');
  const { getStore, resetStoreForTesting } = await import('../src/server/store.js');
  const { hashPassword } = await import('../src/server/crypto.js');
  resetStoreForTesting();

  const capturedLogs: string[] = [];
  const origWarn = console.warn;
  console.warn = (...args: unknown[]) => {
    capturedLogs.push(args.map(String).join(' '));
  };

  const diagApp = createApiApp();
  const diagServer = http.createServer(diagApp);
  await new Promise<void>((resolve) => diagServer.listen(0, '127.0.0.1', resolve));
  const addr = diagServer.address();
  if (!addr || typeof addr === 'string') throw new Error('Failed to bind diagnostics test server');
  const origin = `http://127.0.0.1:${addr.port}`;

  const secretMakerPass = `DiagSecret@${crypto.randomBytes(4).toString('hex')}`;
  const secretAdminPass = `DiagAdmin@${crypto.randomBytes(4).toString('hex')}`;

  try {
    // 1. MISSING_DATABASE_CREDENTIALS on empty store
    const missingRes = await fetch(`${origin}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
      body: JSON.stringify({ username: 'pscrappers', password: secretMakerPass }),
    });
    assert.equal(missingRes.status, 503);
    assert.ok(
      capturedLogs.some((l) => l.includes('MISSING_DATABASE_CREDENTIALS')),
      'Expected MISSING_DATABASE_CREDENTIALS diagnostic'
    );

    // 2. INVALID_PASSWORD_HASH_FORMAT when stored makerPasswordHash is corrupted
    const store = getStore();
    await store.saveCredentials({
      makerUsername: 'pscrappers',
      makerPasswordHash: 'scrypt$bad_salt$not_valid_hex',
      mainAdminPasswordHash: hashPassword(secretAdminPass),
      protectedPasswordHash: hashPassword(secretAdminPass),
      deletePasswordHash: hashPassword(secretAdminPass),
      sessionVersion: 1,
      bootstrappedAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    });
    const invalidFmtRes = await fetch(`${origin}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
      body: JSON.stringify({ username: 'pscrappers', password: secretMakerPass }),
    });
    assert.equal(invalidFmtRes.status, 500);
    const invalidFmtText = await invalidFmtRes.text();
    assert.equal(invalidFmtText.includes('scrypt$'), false, 'Public response must never expose hash');
    assert.ok(
      capturedLogs.some((l) => l.includes('INVALID_PASSWORD_HASH_FORMAT')),
      'Expected INVALID_PASSWORD_HASH_FORMAT diagnostic'
    );

    // 3. Valid hash saved -> test INCORRECT_USERNAME vs INCORRECT_PASSWORD
    const validHash = hashPassword(secretMakerPass);
    await store.saveCredentials({
      makerUsername: 'pscrappers',
      makerPasswordHash: validHash,
      mainAdminPasswordHash: hashPassword(secretAdminPass),
      protectedPasswordHash: hashPassword(secretAdminPass),
      deletePasswordHash: hashPassword(secretAdminPass),
      sessionVersion: 1,
      bootstrappedAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    });

    const wrongUserRes = await fetch(`${origin}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
      body: JSON.stringify({ username: 'wrong_user', password: secretMakerPass }),
    });
    assert.equal(wrongUserRes.status, 401);
    assert.ok(
      capturedLogs.some((l) => l.includes('INCORRECT_USERNAME')),
      'Expected INCORRECT_USERNAME diagnostic'
    );

    const wrongPassRes = await fetch(`${origin}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
      body: JSON.stringify({ username: 'pscrappers', password: 'WrongPassword#99' }),
    });
    assert.equal(wrongPassRes.status, 401);
    assert.ok(
      capturedLogs.some((l) => l.includes('INCORRECT_PASSWORD')),
      'Expected INCORRECT_PASSWORD diagnostic'
    );

    // 4. Main Core Admin diagnostics: INVALID_PASSWORD_HASH_FORMAT and INCORRECT_PASSWORD
    await store.saveCredentials({
      makerUsername: 'user-pscrappers',
      makerPasswordHash: validHash,
      mainAdminPasswordHash: 'corrupted_non_scrypt_hash',
      protectedPasswordHash: hashPassword(secretAdminPass),
      deletePasswordHash: hashPassword(secretAdminPass),
      sessionVersion: 2,
      bootstrappedAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    });
    const invalidAdminFmt = await fetch(`${origin}/api/auth/admin-unlock`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
      body: JSON.stringify({ password: secretAdminPass }),
    });
    assert.equal(invalidAdminFmt.status, 500);

    // 5. Simulate local recovery aligning makerUsername -> user-pscrappers & repairing both hashes
    const recoveredAdminPass = `RecovAdmin@${crypto.randomBytes(4).toString('hex')}`;
    const recoveredMakerPass = `RecovMaker@${crypto.randomBytes(4).toString('hex')}`;
    const recoveredAdminHash = hashPassword(recoveredAdminPass);
    const recoveredMakerHash = hashPassword(recoveredMakerPass);
    const currentCreds = await store.getCredentials();
    assert.ok(currentCreds);
    await store.saveCredentials({
      ...currentCreds,
      makerUsername: 'user-pscrappers',
      makerPasswordHash: recoveredMakerHash,
      mainAdminPasswordHash: recoveredAdminHash,
      sessionVersion: currentCreds.sessionVersion + 1,
      updatedAt: new Date().toISOString(),
    });

    // Wrong Main Core Admin password logs INCORRECT_PASSWORD
    const wrongAdminRes = await fetch(`${origin}/api/auth/admin-unlock`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
      body: JSON.stringify({ password: 'WrongAdminPass#99' }),
    });
    assert.equal(wrongAdminRes.status, 401);

    // 6. Both Main Core Admin and Maker (user-pscrappers) login + logout + re-login succeed cleanly
    const adminOk1 = await fetch(`${origin}/api/auth/admin-unlock`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
      body: JSON.stringify({ password: recoveredAdminPass }),
    });
    assert.equal(adminOk1.status, 200);
    const { token: adminTok1 } = (await adminOk1.json()) as { token: string };
    const adminLogout = await fetch(`${origin}/api/auth/logout`, {
      method: 'POST',
      headers: { 'X-Requested-With': 'XMLHttpRequest', Authorization: `Bearer ${adminTok1}` },
    });
    assert.equal(adminLogout.status, 200);
    const adminOk2 = await fetch(`${origin}/api/auth/admin-unlock`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
      body: JSON.stringify({ password: recoveredAdminPass }),
    });
    assert.equal(adminOk2.status, 200);

    const okLogin1 = await fetch(`${origin}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
      body: JSON.stringify({ username: 'user-pscrappers', password: recoveredMakerPass }),
    });
    assert.equal(okLogin1.status, 200);
    const { token: tok1 } = (await okLogin1.json()) as { token: string };

    const logoutRes = await fetch(`${origin}/api/auth/logout`, {
      method: 'POST',
      headers: { 'X-Requested-With': 'XMLHttpRequest', Authorization: `Bearer ${tok1}` },
    });
    assert.equal(logoutRes.status, 200);

    const okLogin2 = await fetch(`${origin}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
      body: JSON.stringify({ username: 'user-pscrappers', password: recoveredMakerPass }),
    });
    assert.equal(okLogin2.status, 200);

    // 7. Verify ZERO secrets, plaintext passwords, or scrypt hashes leaked into diagnostic logs
    const joinedLogs = capturedLogs.join('\n');
    assert.equal(joinedLogs.includes(secretMakerPass), false, 'Logs must never contain plaintext Maker password');
    assert.equal(joinedLogs.includes(secretAdminPass), false, 'Logs must never contain plaintext Admin password');
    assert.equal(joinedLogs.includes(recoveredAdminPass), false, 'Logs must never contain recovered Admin password');
    assert.equal(joinedLogs.includes(recoveredMakerPass), false, 'Logs must never contain recovered Maker password');
    assert.equal(joinedLogs.includes(validHash), false, 'Logs must never contain scrypt hashes');
    assert.equal(joinedLogs.includes(recoveredAdminHash), false, 'Logs must never contain recovered hashes');
    assert.equal(joinedLogs.includes('WrongPassword#99'), false, 'Logs must never contain attempted passwords');
    assert.equal(joinedLogs.includes('WrongAdminPass#99'), false, 'Logs must never contain attempted admin passwords');
  } finally {
    console.warn = origWarn;
    await new Promise<void>((resolve) => diagServer.close(() => resolve()));
    resetStoreForTesting();
  }
}

async function runMakerSessionAndNextNumbersTests(): Promise<void> {
  const crypto = await import('node:crypto');
  const { getStore, resetStoreForTesting } = await import('../src/server/store.js');
  const { buildCertificatePdfDoc, getCertificatePdfFilename } = await import('../src/lib/pdfGenerator.js');
  const { hashPassword } = await import('../src/server/crypto.js');

  const savedEnv = {
    ADMIN_SESSION_SECRET: process.env.ADMIN_SESSION_SECRET,
    SUPABASE_URL: process.env.SUPABASE_URL,
    SUPABASE_SERVICE_ROLE_KEY: process.env.SUPABASE_SERVICE_ROLE_KEY,
  };

  // Simulate production where ADMIN_SESSION_SECRET is omitted so getSessionSecret()
  // derives a consistent key from server-only Supabase env vars across instances
  delete process.env.ADMIN_SESSION_SECRET;
  // Keep StagingMemoryStore active first by initializing store BEFORE setting fake Supabase env vars for signing derivation
  resetStoreForTesting();
  const sharedStore = getStore();
  process.env.SUPABASE_URL = 'https://mock-project.supabase.co';
  process.env.SUPABASE_SERVICE_ROLE_KEY = `sb_secret_${crypto.randomBytes(16).toString('hex')}`;

  const capturedLogs: string[] = [];
  const origWarn = console.warn;
  console.warn = (...args: unknown[]) => {
    capturedLogs.push(args.map(String).join(' '));
  };

  // Start TWO separate Express instances simulating two Vercel serverless containers
  const appA = createApiApp();
  const appB = createApiApp();
  const serverA = http.createServer(appA);
  const serverB = http.createServer(appB);
  await new Promise<void>((resolve) => serverA.listen(0, '127.0.0.1', resolve));
  await new Promise<void>((resolve) => serverB.listen(0, '127.0.0.1', resolve));
  const addrA = serverA.address();
  const addrB = serverB.address();
  if (!addrA || typeof addrA === 'string' || !addrB || typeof addrB === 'string') {
    throw new Error('Failed to start dual-instance session test servers');
  }
  const originA = `http://127.0.0.1:${addrA.port}`;
  const originB = `http://127.0.0.1:${addrB.port}`;

  const makerPass = `SessMaker@${crypto.randomBytes(5).toString('hex')}`;
  const adminPass = `SessAdmin@${crypto.randomBytes(5).toString('hex')}`;

  try {
    await sharedStore.saveCredentials({
      makerUsername: 'user-pscrappers',
      makerPasswordHash: hashPassword(makerPass),
      mainAdminPasswordHash: hashPassword(adminPass),
      protectedPasswordHash: hashPassword(adminPass),
      deletePasswordHash: hashPassword(adminPass),
      sessionVersion: 2,
      bootstrappedAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    });

    // 1. Unauthenticated request to /api/certificates/next-numbers & POST /api/certificates fails (401 + SESSION_COOKIE_MISSING)
    const unauthNext = await fetch(`${originA}/api/certificates/next-numbers`, {
      headers: { 'X-Requested-With': 'XMLHttpRequest' },
    });
    assert.equal(unauthNext.status, 401);
    const unauthNextJson = (await unauthNext.json()) as { code?: string };
    assert.equal(unauthNextJson.code, 'SESSION_COOKIE_MISSING');

    const unauthCreate = await fetch(`${originA}/api/certificates`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
      body: JSON.stringify({ ownerName: 'Unauthorized' }),
    });
    assert.equal(unauthCreate.status, 401);

    // 2. Maker logs in on Instance A -> receives HttpOnly Secure SameSite=None Partitioned Path=/ cookie
    const loginRes = await fetch(`${originA}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
      body: JSON.stringify({ username: 'user-pscrappers', password: makerPass }),
    });
    assert.equal(loginRes.status, 200);
    const setCookie = loginRes.headers.get('set-cookie') || '';
    assert.ok(setCookie.includes('ps_session='), 'Expected ps_session cookie');
    assert.ok(setCookie.includes('HttpOnly'), 'Expected HttpOnly attribute');
    assert.ok(setCookie.includes('Secure'), 'Expected Secure attribute');
    assert.ok(setCookie.includes('SameSite=None'), 'Expected SameSite=None attribute');
    assert.ok(setCookie.includes('Path=/'), 'Expected Path=/ attribute');
    const cookiePair = setCookie.split(';')[0];
    const loginJson = (await loginRes.json()) as { token: string; session: { sid?: string; username: string } };
    assert.ok(loginJson.session.sid, 'Server-side session ID (sid) must be issued');

    // 3. Using ONLY Cookie (NO Authorization header!) on Instance B -> session remains valid!
    const statusB = await fetch(`${originB}/api/auth/status`, {
      headers: { Cookie: cookiePair, 'X-Requested-With': 'XMLHttpRequest' },
    });
    assert.equal(statusB.status, 200);
    const statusBJson = (await statusB.json()) as { session: { username: string; role: string } | null };
    assert.equal(statusBJson.session?.username, 'user-pscrappers');
    assert.equal(statusBJson.session?.role, 'maker');

    // 4. Refreshing GET /api/certificates/next-numbers 3 times on Instance B succeeds and reserves ZERO numbers!
    const reservedBefore = await sharedStore.getReservedCounts();
    assert.equal(reservedBefore.certCount, 0);
    let lastCandidate: { certificateNumber: string; scrappingRegNumber: string } | null = null;
    for (let i = 0; i < 3; i++) {
      const nextRes = await fetch(`${originB}/api/certificates/next-numbers?issueDate=2026-11-27`, {
        headers: { Cookie: cookiePair, 'X-Requested-With': 'XMLHttpRequest' },
      });
      assert.equal(nextRes.status, 200);
      lastCandidate = (await nextRes.json()) as { certificateNumber: string; scrappingRegNumber: string };
      assert.match(lastCandidate.certificateNumber, /^PS\/26\/R\d{7}$/);
      assert.match(lastCandidate.scrappingRegNumber, /^REG-C\d{6}$/);
    }
    const reservedAfterRefresh = await sharedStore.getReservedCounts();
    assert.equal(reservedAfterRefresh.certCount, 0, 'Refreshing next-numbers must NOT create reservations');
    assert.equal(reservedAfterRefresh.regCount, 0, 'Refreshing next-numbers must NOT create reg reservations');

    // 5. Generate certificate on Instance B using ONLY Cookie + displayed candidate number
    const idempKey = `sess_idemp_${crypto.randomBytes(6).toString('hex')}`;
    const createRes = await fetch(`${originB}/api/certificates`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'XMLHttpRequest',
        'Idempotency-Key': idempKey,
        Cookie: cookiePair,
      },
      body: JSON.stringify({
        certificateNumber: lastCandidate!.certificateNumber,
        scrappingRegNumber: lastCandidate!.scrappingRegNumber,
        issueDate: '2026-11-27',
        handoverDate: '2026-11-26',
        ownerName: 'Session Test Owner',
        ownerAddress: 'Dwarka, New Delhi',
        vehicleRegNumber: 'DL01AB7788',
        make: 'Honda',
        model: 'Activa 6G',
        manufactureYear: 2014,
        chassisNumber: 'ME4JF505AG7123456',
        engineNumber: 'JF50E7123456',
        unhideChassisEngine: false,
        remarks: 'Verified session issuance test',
      }),
    });
    assert.equal(createRes.status, 201);
    const createdJson = (await createRes.json()) as {
      certificate: { id: string; certificateNumber: string; scrappingRegNumber: string };
      idempotentReplay: boolean;
    };
    assert.equal(createdJson.idempotentReplay, false);
    assert.equal(
      createdJson.certificate.certificateNumber,
      lastCandidate!.certificateNumber,
      'Issued certificate number must match displayed Next Available Number'
    );
    assert.equal(
      createdJson.certificate.scrappingRegNumber,
      lastCandidate!.scrappingRegNumber,
      'Issued scrapping reg number must match displayed Next Available Number'
    );

    // 6. Duplicate submission with same Idempotency-Key replays cleanly without creating a second certificate
    const dupRes = await fetch(`${originB}/api/certificates`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'XMLHttpRequest',
        'Idempotency-Key': idempKey,
        Cookie: cookiePair,
      },
      body: JSON.stringify({
        certificateNumber: lastCandidate!.certificateNumber,
        scrappingRegNumber: lastCandidate!.scrappingRegNumber,
        issueDate: '2026-11-27',
        handoverDate: '2026-11-26',
        ownerName: 'Session Test Owner',
        vehicleRegNumber: 'DL01AB7788',
        make: 'Honda',
        model: 'Activa 6G',
        manufactureYear: 2014,
        chassisNumber: 'ME4JF505AG7123456',
        engineNumber: 'JF50E7123456',
      }),
    });
    assert.equal(dupRes.status, 200);
    const dupJson = (await dupRes.json()) as {
      certificate: { id: string };
      idempotentReplay: boolean;
    };
    assert.equal(dupJson.idempotentReplay, true);
    assert.equal(dupJson.certificate.id, createdJson.certificate.id);
    assert.equal((await sharedStore.getAllCertificates()).length, 1, 'Duplicate submission must not create 2nd cert');

    // 7. PDF generation succeeds and filename strictly matches certificate number
    const pdfOut = await buildCertificatePdfDoc(createdJson.certificate as never, {
      customDomain: 'https://parivahan.example.test',
    });
    const expectedFileName = getCertificatePdfFilename(createdJson.certificate.certificateNumber);
    assert.equal(pdfOut.fileName, expectedFileName, 'PDF filename must match certificate number');
    const pdfBytes = Buffer.from(pdfOut.doc.output('arraybuffer'));
    assert.ok(pdfBytes.subarray(0, 5).toString('utf8') === '%PDF-');
    assert.ok(pdfBytes.length > 10_000);

    // 8. Authenticated PDF failure diagnostic endpoint logs PDF_GENERATION_FAILURE cleanly
    const pdfDiag = await fetch(`${originB}/api/diagnostics/pdf-failure`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'XMLHttpRequest',
        Cookie: cookiePair,
      },
      body: JSON.stringify({ certificateId: createdJson.certificate.id, reason: 'simulated_test_error' }),
    });
    assert.equal(pdfDiag.status, 200);

    // 9. Logout on Instance A revokes server-side session -> BOTH Cookie AND Bearer token rejected on Instance B!
    const logoutRes = await fetch(`${originA}/api/auth/logout`, {
      method: 'POST',
      headers: { 'X-Requested-With': 'XMLHttpRequest', Cookie: cookiePair },
    });
    assert.equal(logoutRes.status, 200);

    const cookieAfterLogout = await fetch(`${originB}/api/certificates/next-numbers`, {
      headers: { Cookie: cookiePair, 'X-Requested-With': 'XMLHttpRequest' },
    });
    assert.equal(cookieAfterLogout.status, 401, 'Logged-out session cookie must be rejected across instances');

    const bearerAfterLogout = await fetch(`${originB}/api/certificates/next-numbers`, {
      headers: { Authorization: `Bearer ${loginJson.token}`, 'X-Requested-With': 'XMLHttpRequest' },
    });
    assert.equal(bearerAfterLogout.status, 401, 'Logged-out Bearer token must be rejected across instances');

    // 10. Verify secret-free diagnostics captured expected codes without leaking cookies, tokens, or passwords
    const joined = capturedLogs.join('\n');
    assert.ok(joined.includes('SESSION_COOKIE_MISSING'), 'Expected SESSION_COOKIE_MISSING diagnostic');
    assert.ok(joined.includes('SESSION_VALIDATION_FAILED'), 'Expected SESSION_VALIDATION_FAILED diagnostic');
    assert.ok(joined.includes('PDF_GENERATION_FAILURE'), 'Expected PDF_GENERATION_FAILURE diagnostic');
    assert.equal(joined.includes(loginJson.token), false, 'Logs must never expose session token');
    assert.equal(joined.includes(cookiePair), false, 'Logs must never expose session cookie');
    assert.equal(joined.includes(makerPass), false, 'Logs must never expose Maker password');
  } finally {
    console.warn = origWarn;
    await new Promise<void>((resolve) => serverA.close(() => resolve()));
    await new Promise<void>((resolve) => serverB.close(() => resolve()));
    for (const [k, v] of Object.entries(savedEnv)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    resetStoreForTesting();
  }
}

async function runPdfOptionalFieldsAndManufacturersTests(): Promise<void> {
  const { buildCertificatePdfDoc } = await import('../src/lib/pdfGenerator.js');
  const { COMMON_MANUFACTURERS, OTHER_MANUFACTURER_VALUE } = await import(
    '../src/shared/vehicleData.js'
  );

  // Verify exact simplified manufacturer list
  assert.deepEqual([...COMMON_MANUFACTURERS], [
    'Hero MotoCorp',
    'Yamaha',
    'Bajaj',
    'HERO',
    'HERO HONDA',
    'TVS',
    'Royal Enfield',
    'Suzuki',
  ]);
  assert.equal(OTHER_MANUFACTURER_VALUE, '__OTHER__');

  const extractPdfPageText = (doc: { internal: { pages: string[][] } }): string =>
    (doc.internal.pages[1] ?? []).join('\n');

  const baseCert = {
    id: 'cert-pdf-test',
    certificateNumber: 'PS-26-TEST0001',
    scrappingRegNumber: 'SCR-26-TEST0001',
    issueDate: '2026-11-27',
    handoverDate: '2026-11-26',
    ownerName: 'Rajesh Sharma',
    ownerAddress: '',
    idProofType: '' as const,
    idProofNumber: '',
    vehicleRegNumber: 'DL01AB1234',
    make: 'Hero MotoCorp',
    model: 'Splendor Plus',
    manufactureYear: 2013,
    chassisNumber: 'MBLHA10EYD9A12345',
    engineNumber: 'HA10EJD9A12345',
    unhideChassisEngine: false,
    facilityName: 'Parivahan Scrappers Authorized RVSF',
    facilityRvsfCode: 'PS-RVSF-DEL-01',
    facilityAddress: 'B12, Dwarka, New Delhi.',
    remarks: '',
    status: 'ACTIVE' as const,
    version: 1,
    canonicalHash: 'a'.repeat(64),
    qrToken: 'tok_test_123456',
    createdAt: '2026-11-27T00:00:00.000Z',
    updatedAt: '2026-11-27T00:00:00.000Z',
    createdBy: 'test-maker',
    createdByRole: 'maker' as const,
    driveSyncStatus: 'NOT_CONFIGURED' as const,
    versionHistory: [],
  };

  const assertCommonPdfInvariants = (
    doc: { getNumberOfPages: () => number; output: (type: 'arraybuffer') => ArrayBuffer },
    pageStream: string
  ) => {
    assert.equal(doc.getNumberOfPages(), 1, 'Certificate PDF must remain a single A4 page');
    const bytes = Buffer.from(doc.output('arraybuffer'));
    assert.equal(bytes.subarray(0, 5).toString('utf8'), '%PDF-');
    assert.equal(pageStream.includes('Issuing Facility'), false, 'PDF must not include Issuing Facility');
    assert.equal(
      pageStream.includes('Parivahan Scrappers Authorized RVSF'),
      false,
      'PDF must not include Parivahan Scrappers Authorized RVSF'
    );
    assert.equal(pageStream.includes('Not Provided'), false, 'PDF must never print Not Provided');
    assert.equal(pageStream.includes('(N/A)'), false, 'PDF must never print N/A');
  };

  // Case 1: Address and ID both provided
  const case1 = await buildCertificatePdfDoc(
    {
      ...baseCert,
      ownerAddress: '45 Green Park Extension, New Delhi 110016',
      idProofType: 'Aadhaar Card',
      idProofNumber: 'XXXX-XXXX-9012',
    },
    { customDomain: 'https://parivahan.example.test' }
  );
  const stream1 = extractPdfPageText(case1.doc as unknown as { internal: { pages: string[][] } });
  assertCommonPdfInvariants(case1.doc, stream1);
  assert.ok(stream1.includes('(Address)'), 'Case 1 must include Address label');
  assert.ok(stream1.includes('45 Green Park Extension'), 'Case 1 must include address value');
  assert.ok(stream1.includes('(ID Proof Number)'), 'Case 1 must include ID Proof Number label');
  assert.ok(stream1.includes('Aadhaar Card: XXXX-XXXX-9012'), 'Case 1 must include ID value');

  // Case 2: Address and ID both blank
  const case2 = await buildCertificatePdfDoc(
    {
      ...baseCert,
      ownerAddress: '   ',
      idProofType: '',
      idProofNumber: '',
    },
    { customDomain: 'https://parivahan.example.test' }
  );
  const stream2 = extractPdfPageText(case2.doc as unknown as { internal: { pages: string[][] } });
  assertCommonPdfInvariants(case2.doc, stream2);
  assert.equal(stream2.includes('(Address)'), false, 'Case 2 must hide Address label when blank');
  assert.equal(
    stream2.includes('(ID Proof Number)'),
    false,
    'Case 2 must hide ID Proof Number label when blank'
  );

  // Case 3: Only Address provided (ID blank)
  const case3 = await buildCertificatePdfDoc(
    {
      ...baseCert,
      ownerAddress: 'Plot 19, Sector 14, Gurugram',
      idProofType: 'PAN Card',
      idProofNumber: '   ',
    },
    { customDomain: 'https://parivahan.example.test' }
  );
  const stream3 = extractPdfPageText(case3.doc as unknown as { internal: { pages: string[][] } });
  assertCommonPdfInvariants(case3.doc, stream3);
  assert.ok(stream3.includes('(Address)'), 'Case 3 must show Address label');
  assert.ok(stream3.includes('Plot 19, Sector 14, Gurugram'), 'Case 3 must show address value');
  assert.equal(
    stream3.includes('(ID Proof Number)'),
    false,
    'Case 3 must hide ID Proof Number when ID number is blank'
  );

  // Case 4: Only ID provided (Address blank)
  const case4 = await buildCertificatePdfDoc(
    {
      ...baseCert,
      ownerAddress: '',
      idProofType: 'PAN Card',
      idProofNumber: 'ABCDE1234F',
    },
    { customDomain: 'https://parivahan.example.test' }
  );
  const stream4 = extractPdfPageText(case4.doc as unknown as { internal: { pages: string[][] } });
  assertCommonPdfInvariants(case4.doc, stream4);
  assert.equal(stream4.includes('(Address)'), false, 'Case 4 must hide Address label when blank');
  assert.ok(stream4.includes('(ID Proof Number)'), 'Case 4 must show ID Proof Number label');
  assert.ok(stream4.includes('PAN Card: ABCDE1234F'), 'Case 4 must show ID proof value');

  // Case 5: Manufacturer selected from preset dropdown
  const case5 = await buildCertificatePdfDoc(
    {
      ...baseCert,
      make: 'Hero MotoCorp',
    },
    { customDomain: 'https://parivahan.example.test' }
  );
  const stream5 = extractPdfPageText(case5.doc as unknown as { internal: { pages: string[][] } });
  assertCommonPdfInvariants(case5.doc, stream5);
  assert.ok(stream5.includes('(Hero MotoCorp)'), 'Case 5 must print selected dropdown manufacturer');

  // Case 6: Other selected with custom manufacturer name
  const case6 = await buildCertificatePdfDoc(
    {
      ...baseCert,
      make: 'Kawasaki Custom Motors',
    },
    { customDomain: 'https://parivahan.example.test' }
  );
  const stream6 = extractPdfPageText(case6.doc as unknown as { internal: { pages: string[][] } });
  assertCommonPdfInvariants(case6.doc, stream6);
  assert.ok(
    stream6.includes('(Kawasaki Custom Motors)'),
    'Case 6 must print exact custom manufacturer name'
  );
  assert.equal(stream6.includes('__OTHER__'), false, 'Case 6 must never print __OTHER__');
}

async function runTwoBrandScrapRouteAndRememberMeTests(): Promise<void> {
  const crypto = await import('node:crypto');
  const { getStore, resetStoreForTesting } = await import('../src/server/store.js');
  const { computeCanonicalHash, generateQrToken, hashPassword } = await import('../src/server/crypto.js');
  const { buildCertificatePdfDoc } = await import('../src/lib/pdfGenerator.js');

  const savedEnv = {
    SCRAP_ROUTE_PIN: process.env.SCRAP_ROUTE_PIN,
    SCRAP_ROUTE_PIN_HASH: process.env.SCRAP_ROUTE_PIN_HASH,
  };

  resetStoreForTesting();
  const store = getStore();

  const makerPass = `TwoBrandMaker@${crypto.randomBytes(5).toString('hex')}`;
  const adminPass = `TwoBrandAdmin@${crypto.randomBytes(5).toString('hex')}`;
  const scrapRoutePin = `SR-${crypto.randomBytes(3).toString('hex').toUpperCase()}`;

  // Configure SCRAP_ROUTE_PIN dynamically for test (never hardcoded)
  process.env.SCRAP_ROUTE_PIN = scrapRoutePin;
  delete process.env.SCRAP_ROUTE_PIN_HASH;

  const app = createApiApp();
  const srv = http.createServer(app);
  await new Promise<void>((resolve) => srv.listen(0, '127.0.0.1', resolve));
  const addr = srv.address();
  if (!addr || typeof addr === 'string') throw new Error('Failed to start two-brand test server');
  const origin = `http://127.0.0.1:${addr.port}`;

  const extractPdfPageText = (doc: { internal: { pages: string[][] } }): string =>
    (doc.internal.pages[1] ?? []).join('\n');

  const extractCookies = (res: Response): string[] => {
    const hdrs = res.headers as unknown as { getSetCookie?: () => string[] };
    if (typeof hdrs.getSetCookie === 'function') return hdrs.getSetCookie();
    const raw = res.headers.get('set-cookie');
    return raw ? [raw] : [];
  };

  try {
    await store.saveCredentials({
      makerUsername: 'user-pscrappers',
      makerPasswordHash: hashPassword(makerPass),
      mainAdminPasswordHash: hashPassword(adminPass),
      protectedPasswordHash: hashPassword(adminPass),
      deletePasswordHash: hashPassword(adminPass),
      sessionVersion: 1,
      bootstrappedAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    });

    // 1. Seed a legacy Parivahan certificate WITHOUT `brand` field to confirm 100% backward compatibility
    const legacyToken = generateQrToken();
    const legacyBase = {
      certificateNumber: 'PS/26/R9991111',
      scrappingRegNumber: 'REG-C991111',
      issueDate: '2026-10-15',
      handoverDate: '2026-10-14',
      ownerName: 'Legacy Parivahan Owner',
      ownerAddress: 'Rohini Sector 8, Delhi',
      idProofType: 'PAN Card' as const,
      idProofNumber: 'ABCDE1234F',
      vehicleRegNumber: 'DL08CD4321',
      make: 'Hero MotoCorp',
      model: 'Splendor',
      manufactureYear: 2012,
      chassisNumber: 'MBLHA10EYC9A54321',
      engineNumber: 'HA10EJC9A54321',
      unhideChassisEngine: false,
      facilityName: 'Parivahan Scrappers Authorized RVSF',
      facilityRvsfCode: 'PS-RVSF-DEL-01',
      facilityAddress: 'Industrial Area Phase II',
      remarks: 'Legacy pre-two-brand record',
      version: 1,
      status: 'ACTIVE' as const,
      qrToken: legacyToken,
    };
    const legacyHash = computeCanonicalHash(legacyBase);
    await store.createCertificateAtomic({
      certificate: {
        ...legacyBase,
        id: 'cert_legacy_no_brand',
        canonicalHash: legacyHash,
        qrToken: legacyToken,
        createdAt: '2026-10-15T08:00:00.000Z',
        updatedAt: '2026-10-15T08:00:00.000Z',
        createdBy: 'user-pscrappers',
        createdByRole: 'maker',
        versionHistory: [],
        driveSyncStatus: 'NOT_CONFIGURED',
      },
      idempotencyKey: 'legacy_seed_1',
      auditLog: {
        id: 'aud_legacy_seed_1',
        timestamp: '2026-10-15T08:00:00.000Z',
        actor: 'user-pscrappers',
        actorRole: 'maker',
        action: 'CERTIFICATE_CREATED',
        certificateId: 'cert_legacy_no_brand',
        certificateNumber: legacyBase.certificateNumber,
      },
    });

    const verifyLegacy = await fetch(
      `${origin}/api/verify?certificateNumber=${encodeURIComponent(legacyBase.certificateNumber)}&token=${encodeURIComponent(legacyToken)}`
    );
    assert.equal(verifyLegacy.status, 200);
    const verifyLegacyJson = (await verifyLegacy.json()) as Record<string, unknown>;
    assert.equal(verifyLegacyJson.verified, true, 'Legacy record without brand must still pass verification');
    assert.equal(verifyLegacyJson.integrityMatch, true, 'Legacy SHA-256 hash must remain identical');
    assert.equal(verifyLegacyJson.tokenMatch, true);
    assert.equal(verifyLegacyJson.brand, 'parivahan');
    assert.equal(verifyLegacyJson.brandDisplayName, 'Parivahan Scrappers');

    // 2. Maker login with rememberMe: true creates a 30-day persistent cookie session
    const loginRes = await fetch(`${origin}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
      body: JSON.stringify({ username: 'user-pscrappers', password: makerPass, rememberMe: true }),
    });
    assert.equal(loginRes.status, 200);
    const loginCookies = extractCookies(loginRes);
    const sessionSetCookie = loginCookies.find((c) => c.startsWith('ps_session=')) || '';
    assert.ok(sessionSetCookie.includes('HttpOnly'), 'Remember Me cookie must be HttpOnly');
    assert.ok(sessionSetCookie.includes('Secure'), 'Remember Me cookie must be Secure');
    assert.ok(sessionSetCookie.includes('SameSite=None'), 'Remember Me cookie must be SameSite=None');
    assert.ok(sessionSetCookie.includes('Max-Age=2592000'), 'Remember Me cookie must have 30-day Max-Age');
    const sessionCookiePair = sessionSetCookie.split(';')[0];
    const loginJson = (await loginRes.json()) as {
      token: string;
      session: {
        sid: string;
        rememberMe?: boolean;
        expiresAt: string;
      };
    };
    assert.equal(loginJson.session.rememberMe, true);
    const ttlMs = new Date(loginJson.session.expiresAt).getTime() - Date.now();
    assert.ok(ttlMs > 29 * 24 * 60 * 60 * 1000, 'Remember Me session expiry must exceed 29 days');

    // Confirm cookie-only automatic sign-in via /api/auth/status returns active session & Scrap Route PIN status
    const statusRes = await fetch(`${origin}/api/auth/status`, {
      headers: { Cookie: sessionCookiePair, 'X-Requested-With': 'XMLHttpRequest' },
    });
    assert.equal(statusRes.status, 200);
    const statusJson = (await statusRes.json()) as {
      session: { username: string; rememberMe?: boolean } | null;
      scrapRouteAuthorized?: boolean;
      scrapRoutePinConfigured?: boolean;
    };
    assert.equal(statusJson.session?.username, 'user-pscrappers');
    assert.equal(statusJson.session?.rememberMe, true);
    assert.equal(statusJson.scrapRouteAuthorized, false);
    assert.equal(statusJson.scrapRoutePinConfigured, true);

    // 3. Parivahan issuance works without Scrap Route PIN & PDF matches updated Parivahan branding
    const psNextRes = await fetch(`${origin}/api/certificates/next-numbers?brand=parivahan&issueDate=2026-11-27`, {
      headers: { Cookie: sessionCookiePair, 'X-Requested-With': 'XMLHttpRequest' },
    });
    assert.equal(psNextRes.status, 200);
    const psNext = (await psNextRes.json()) as {
      brand: string;
      certificateNumber: string;
      scrappingRegNumber: string;
    };
    assert.equal(psNext.brand, 'parivahan');
    assert.match(psNext.certificateNumber, /^PS\/26\/R\d{7}$/);
    assert.match(psNext.scrappingRegNumber, /^REG-C\d{6}$/);

    const psCreateRes = await fetch(`${origin}/api/certificates`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'XMLHttpRequest',
        'Idempotency-Key': `ps_brand_${crypto.randomBytes(5).toString('hex')}`,
        Cookie: sessionCookiePair,
      },
      body: JSON.stringify({
        brand: 'parivahan',
        certificateNumber: psNext.certificateNumber,
        scrappingRegNumber: psNext.scrappingRegNumber,
        issueDate: '2026-11-27',
        handoverDate: '2026-11-26',
        ownerName: 'Parivahan TwoBrand Owner',
        ownerAddress: 'Janakpuri, New Delhi',
        vehicleRegNumber: 'DL09PQ1122',
        make: 'Bajaj',
        model: 'Pulsar 150',
        manufactureYear: 2014,
        chassisNumber: 'MD2A11CZ0ECA11223',
        engineNumber: 'DHYCE11223',
        unhideChassisEngine: false,
      }),
    });
    assert.equal(psCreateRes.status, 201);
    const psCert = ((await psCreateRes.json()) as { certificate: Record<string, unknown> }).certificate;
    assert.equal(psCert.brand, 'parivahan');

    const extractPdfTjText = (stream: string): string => {
      const parts: string[] = [];
      const re = /\(([^)\\]*(?:\\.[^)\\]*)*)\)\s*Tj/g;
      let m: RegExpExecArray | null;
      while ((m = re.exec(stream)) !== null) {
        parts.push(m[1].replace(/\\([()\\])/g, '$1'));
      }
      return parts.join(' ').replace(/\s+/g, ' ');
    };

    const psPdf = await buildCertificatePdfDoc(psCert as never, {
      customDomain: 'https://verify.example.test',
    });
    assert.equal(psPdf.doc.getNumberOfPages(), 1);
    assert.equal(Math.round(psPdf.doc.internal.pageSize.getWidth()), 210);
    assert.equal(Math.round(psPdf.doc.internal.pageSize.getHeight()), 297);
    const psStream = extractPdfPageText(psPdf.doc as unknown as { internal: { pages: string[][] } });
    const psPlainText = extractPdfTjText(psStream);
    assert.ok(psPlainText.includes('PARIVAHAN SCRAPPERS'), 'Parivahan PDF must show PARIVAHAN SCRAPPERS');
    assert.ok(
      psPlainText.includes('A UNIT OF SCRAP ROUTE (VERIFIED)'),
      'Parivahan PDF intro must show A UNIT OF SCRAP ROUTE (VERIFIED)'
    );
    assert.ok(
      psPlainText.includes('https://parivahanscrappers.netlify.app/'),
      'Parivahan PDF must show https://parivahanscrappers.netlify.app/'
    );
    assert.ok(
      psPlainText.includes(
        'This is to certify that the motor vehicle mentioned below has been received by PARIVAHAN SCRAPPERS (A UNIT OF SCRAP ROUTE (VERIFIED)) for dismantling and environmentally sound recycling'
      ),
      'Parivahan PDF must match approved default intro wording'
    );
    assert.ok(
      psPlainText.includes(`Reg. No. : ${String(psCert.scrappingRegNumber)}`),
      'Parivahan PDF header must show dynamic Reg. No. matching scrappingRegNumber'
    );
    assert.ok(
      psPlainText.includes('TO VERIFY THE AUTHENTICITY') &&
        psPlainText.includes('LIFETIME SCAN & VERIFY'),
      'Parivahan PDF QR panel must show approved verification labels'
    );
    assert.equal(
      psStream.includes('A Unit of Scrap Route (Verified)'),
      false,
      'Parivahan PDF must NOT include Scrap Route title-case verified subtitle'
    );
    assert.equal(
      psStream.includes('DIGITALLY SIGNED & ONLINE VERIFIABLE'),
      false,
      'Parivahan PDF must NOT include Scrap Route bottom digital verification block'
    );
    assert.equal(
      psStream.includes('Digitally Signed Certificate'),
      false,
      'Parivahan PDF must NOT include Scrap Route digitally signed signature line'
    );
    assert.equal(
      psStream.toLowerCase().includes('scrapping yard'),
      false,
      'Parivahan PDF must never mention Scrapping Yard Ltd.'
    );
    assert.equal(
      psStream.includes('parivahan-scrappers.netlify.app'),
      false,
      'Parivahan PDF must not use the old hyphenated URL'
    );

    // 4. Unverified Scrap Route access is strictly rejected (403 SCRAP_ROUTE_PIN_REQUIRED)
    const srNextBlocked = await fetch(
      `${origin}/api/certificates/next-numbers?brand=scrap_route&issueDate=2026-11-27`,
      { headers: { Cookie: sessionCookiePair, 'X-Requested-With': 'XMLHttpRequest' } }
    );
    assert.equal(srNextBlocked.status, 403);
    assert.equal(((await srNextBlocked.json()) as { code?: string }).code, 'SCRAP_ROUTE_PIN_REQUIRED');

    const srCreateBlocked = await fetch(`${origin}/api/certificates`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'XMLHttpRequest',
        Cookie: sessionCookiePair,
      },
      body: JSON.stringify({
        brand: 'scrap_route',
        issueDate: '2026-11-27',
        handoverDate: '2026-11-26',
        ownerName: 'Blocked Scrap Route Owner',
        vehicleRegNumber: 'DL01SR0001',
        make: 'TVS',
        model: 'Jupiter',
        manufactureYear: 2015,
        chassisNumber: 'MD626BG4XF1A00001',
        engineNumber: 'BG4F1A00001',
      }),
    });
    assert.equal(srCreateBlocked.status, 403);
    assert.equal(((await srCreateBlocked.json()) as { code?: string }).code, 'SCRAP_ROUTE_PIN_REQUIRED');

    // 5. Scrap Route PIN verification: rejects wrong PIN (401) and rate limits after 5 failures (429)
    // Use a separate client IP header is ignored unless trust proxy, so test wrong PIN attempts first then verify with hash mode
    const wrongPin1 = await fetch(`${origin}/api/auth/scrap-route/verify-pin`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'XMLHttpRequest',
        Cookie: sessionCookiePair,
      },
      body: JSON.stringify({ pin: 'WRONG-PIN-000' }),
    });
    assert.equal(wrongPin1.status, 401);

    // Verify valid PIN succeeds with salted scrypt hash env var too!
    delete process.env.SCRAP_ROUTE_PIN;
    process.env.SCRAP_ROUTE_PIN_HASH = hashPassword(scrapRoutePin);

    const okPinRes = await fetch(`${origin}/api/auth/scrap-route/verify-pin`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'XMLHttpRequest',
        Cookie: sessionCookiePair,
      },
      body: JSON.stringify({ pin: scrapRoutePin }),
    });
    assert.equal(okPinRes.status, 200);
    const srCookies = extractCookies(okPinRes);
    const srSetCookie = srCookies.find((c) => c.startsWith('ps_sr_auth=')) || '';
    assert.ok(srSetCookie.includes('HttpOnly'), 'ps_sr_auth cookie must be HttpOnly');
    assert.ok(srSetCookie.includes('Secure'), 'ps_sr_auth cookie must be Secure');
    assert.ok(srSetCookie.includes('SameSite=None'), 'ps_sr_auth cookie must be SameSite=None');
    const srCookiePair = srSetCookie.split(';')[0];
    const okPinJson = (await okPinRes.json()) as {
      authorized: boolean;
      scrapRouteToken: string;
      expiresAt: string;
    };
    assert.equal(okPinJson.authorized, true);
    assert.ok(okPinJson.scrapRouteToken.length > 20);

    const combinedCookie = `${sessionCookiePair}; ${srCookiePair}`;

    // 6. Scrap Route candidate numbers & atomic issuance succeed with disjoint SR numbering
    const srNextRes = await fetch(`${origin}/api/certificates/next-numbers?brand=scrap_route&issueDate=2026-11-27`, {
      headers: { Cookie: combinedCookie, 'X-Requested-With': 'XMLHttpRequest' },
    });
    assert.equal(srNextRes.status, 200);
    const srNext = (await srNextRes.json()) as {
      brand: string;
      certificateNumber: string;
      scrappingRegNumber: string;
    };
    assert.equal(srNext.brand, 'scrap_route');
    assert.match(srNext.certificateNumber, /^SR\/26\/R\d{7}$/);
    assert.match(srNext.scrappingRegNumber, /^SR-REG-\d{6}$/);

    const srCreateRes = await fetch(`${origin}/api/certificates`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'XMLHttpRequest',
        'Idempotency-Key': `sr_brand_${crypto.randomBytes(5).toString('hex')}`,
        Cookie: combinedCookie,
      },
      body: JSON.stringify({
        brand: 'scrap_route',
        certificateNumber: srNext.certificateNumber,
        scrappingRegNumber: srNext.scrappingRegNumber,
        issueDate: '2026-11-27',
        handoverDate: '2026-11-26',
        ownerName: 'Scrap Route Official Owner',
        ownerAddress: 'Sector 21, Gurugram, Haryana',
        vehicleRegNumber: 'HR26SR8899',
        make: 'Yamaha',
        model: 'FZ-S',
        manufactureYear: 2015,
        chassisNumber: 'ME1RG0627F0088991',
        engineNumber: 'G3C8E0088991',
        unhideChassisEngine: false,
      }),
    });
    assert.equal(srCreateRes.status, 201);
    const srCert = ((await srCreateRes.json()) as { certificate: Record<string, unknown> }).certificate;
    assert.equal(srCert.brand, 'scrap_route');
    assert.equal(srCert.certificateNumber, srNext.certificateNumber);
    assert.equal(srCert.scrappingRegNumber, srNext.scrappingRegNumber);

    // 7. Scrap Route PDF must render the updated Scrap Route Verified Unit template cleanly on 1 A4 page
    const beforeCertSnapshot = await store.getCertificateById(String(srCert.id));
    const srPdf = await buildCertificatePdfDoc(srCert as never, {
      customDomain: 'https://verify.example.test',
    });
    assert.equal(srPdf.doc.getNumberOfPages(), 1);
    assert.equal(Math.round(srPdf.doc.internal.pageSize.getWidth()), 210);
    assert.equal(Math.round(srPdf.doc.internal.pageSize.getHeight()), 297);
    const srStream = extractPdfPageText(srPdf.doc as unknown as { internal: { pages: string[][] } });
    const srPlainText = extractPdfTjText(srStream);
    assert.ok(srPlainText.includes('PARIVAHAN SCRAPPERS'), 'Scrap Route PDF must include PARIVAHAN SCRAPPERS');
    const verifiedUnitMatches = srPlainText.match(/A UNIT OF SCRAP ROUTE \(VERIFIED\)/g) || [];
    assert.equal(
      verifiedUnitMatches.length,
      3,
      'Scrap Route PDF must display "A UNIT OF SCRAP ROUTE (VERIFIED)" in exactly 3 places (Top Header, Intro Paragraph, Bottom Signature)'
    );
    assert.ok(
      srPlainText.includes(
        'This certificate is issued by PARIVAHAN SCRAPPERS, A UNIT OF SCRAP ROUTE (VERIFIED), confirming the receipt of the mentioned vehicle for responsible dismantling and environmentally sound recycling.'
      ),
      'Scrap Route PDF must display the exact updated issuer description'
    );
    assert.ok(
      srPlainText.includes('Digitally Signed & Online Verifiable Certificate'),
      'Scrap Route PDF must include Bottom Digital Verification heading'
    );
    assert.ok(
      srPlainText.includes(
        'This certificate is digitally issued and can be independently verified through its unique QR code and certificate number.'
      ),
      'Scrap Route PDF must include Bottom Digital Verification description'
    );
    assert.ok(srPlainText.includes(String(srCert.certificateNumber)), 'Scrap Route PDF must include SR certificate number');
    assert.ok(srPlainText.includes(String(srCert.scrappingRegNumber)), 'Scrap Route PDF must include SR-REG number');
    assert.ok(
      srPlainText.includes('https://verify.example.test/verify?'),
      'Scrap Route PDF must include the real certificate verification URL'
    );
    assert.equal(
      srPlainText.includes('STATUS:'),
      false,
      'Scrap Route PDF must NEVER fabricate a verification status when not confirmed by /api/verify'
    );
    assert.equal(
      srPlainText.toLowerCase().includes('scrapping yard'),
      false,
      'Scrap Route PDF must NEVER contain "Scrapping Yard"'
    );
    assert.equal(
      srPlainText.toLowerCase().includes('netlify.app'),
      false,
      'Scrap Route PDF must NEVER display the Parivahan Netlify website'
    );

    // Test Scrap Route PDF across ALL Owner row combinations (1 row, 2 rows, 3 rows w/ long address + ID, and CANCELLED)
    for (const variant of [
      { ...srCert, ownerAddress: '', idProofType: '', idProofNumber: '' },
      {
        ...srCert,
        ownerAddress:
          'Plot No. 48, Industrial Phase-II, Sector 21, Near Expressway, Gurugram, Haryana 122016',
        idProofType: '',
        idProofNumber: '',
      },
      {
        ...srCert,
        ownerAddress:
          'Plot No. 48, Industrial Phase-II, Sector 21, Near Expressway, Gurugram, Haryana 122016',
        idProofType: 'Aadhaar',
        idProofNumber: 'XXXX-XXXX-4321',
      },
      {
        ...srCert,
        ownerAddress: 'Sector 21, Gurugram, Haryana',
        idProofType: 'PAN',
        idProofNumber: 'ABCDE1234F',
        status: 'CANCELLED',
      },
    ]) {
      const variantPdf = await buildCertificatePdfDoc(variant as never, {
        customDomain: 'https://verify.example.test',
        verificationStatus: { confirmed: false, statusLabel: 'MUST NOT SHOW' },
      });
      assert.equal(
        variantPdf.doc.getNumberOfPages(),
        1,
        'Every Scrap Route PDF variant must fit strictly on 1 A4 page'
      );
      const variantText = extractPdfPageText(
        variantPdf.doc as unknown as { internal: { pages: string[][] } }
      );
      assert.equal(
        variantText.includes('MUST NOT SHOW'),
        false,
        'Unconfirmed verificationStatus must never appear in Scrap Route PDF'
      );
    }

    // 8. Public QR Verification for BOTH brands returns verified: true, integrityMatch: true, and accurate brand
    const verifyPs = await fetch(
      `${origin}/api/verify?certificateNumber=${encodeURIComponent(String(psCert.certificateNumber))}&token=${encodeURIComponent(String(psCert.qrToken))}`
    );
    assert.equal(verifyPs.status, 200);
    const verifyPsJson = (await verifyPs.json()) as Record<string, unknown>;
    assert.equal(verifyPsJson.verified, true);
    assert.equal(verifyPsJson.integrityMatch, true);
    assert.equal(verifyPsJson.tokenMatch, true);
    assert.equal(verifyPsJson.brand, 'parivahan');
    assert.equal(verifyPsJson.brandDisplayName, 'Parivahan Scrappers');

    const verifySr = await fetch(
      `${origin}/api/verify?certificateNumber=${encodeURIComponent(String(srCert.certificateNumber))}&token=${encodeURIComponent(String(srCert.qrToken))}`
    );
    assert.equal(verifySr.status, 200);
    const verifySrJson = (await verifySr.json()) as Record<string, unknown>;
    assert.equal(verifySrJson.verified, true);
    assert.equal(verifySrJson.integrityMatch, true);
    assert.equal(verifySrJson.tokenMatch, true);
    assert.equal(verifySrJson.brand, 'scrap_route');
    assert.equal(verifySrJson.brandDisplayName, 'SCRAP ROUTE');

    // Confirm Scrap Route PDF renders verification status ONLY when confirmed by /api/verify
    const srConfirmedPdf = await buildCertificatePdfDoc(srCert as never, {
      customDomain: 'https://verify.example.test',
      verificationStatus: {
        confirmed: verifySrJson.verified === true && verifySrJson.integrityMatch === true,
        statusLabel: 'VERIFIED ACTIVE',
      },
    });
    assert.equal(srConfirmedPdf.doc.getNumberOfPages(), 1);
    const srConfirmedText = extractPdfPageText(
      srConfirmedPdf.doc as unknown as { internal: { pages: string[][] } }
    );
    assert.ok(
      srConfirmedText.includes('STATUS: VERIFIED ACTIVE'),
      'Scrap Route PDF should display confirmed verification status when supplied from /api/verify'
    );

    // Confirm existing certificate record in store remained 100% untouched by PDF generation
    const afterCertSnapshot = await store.getCertificateById(String(srCert.id));
    assert.deepEqual(
      afterCertSnapshot,
      beforeCertSnapshot,
      'PDF generation must never modify existing certificate records'
    );

    // 9. Brand immutability on Maker Edit AND Admin Edit (HTTP 403 if brand switch attempted)
    const makerBrandSwitch = await fetch(`${origin}/api/certificates/${srCert.id}`, {
      method: 'PUT',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'XMLHttpRequest',
        Cookie: combinedCookie,
      },
      body: JSON.stringify({ brand: 'parivahan', ownerName: 'Attempt Switch' }),
    });
    assert.equal(makerBrandSwitch.status, 403, 'Maker must not be able to change certificate brand on edit');

    const makerValidSrEdit = await fetch(`${origin}/api/certificates/${srCert.id}`, {
      method: 'PUT',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'XMLHttpRequest',
        Cookie: combinedCookie,
      },
      body: JSON.stringify({ ownerName: 'Scrap Route Updated Owner' }),
    });
    assert.equal(makerValidSrEdit.status, 200);
    const updatedSr = ((await makerValidSrEdit.json()) as { certificate: Record<string, unknown> }).certificate;
    assert.equal(updatedSr.brand, 'scrap_route', 'Edited Scrap Route certificate must preserve brand');

    // Admin unlock still works and Admin edit also blocks brand switching
    const adminUnlock = await fetch(`${origin}/api/auth/admin-unlock`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
      body: JSON.stringify({ password: adminPass }),
    });
    assert.equal(adminUnlock.status, 200);
    const adminToken = ((await adminUnlock.json()) as { token: string }).token;

    const adminBrandSwitch = await fetch(`${origin}/api/admin/certificates/${psCert.id}`, {
      method: 'PUT',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'XMLHttpRequest',
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        updates: { brand: 'scrap_route', ownerName: 'Admin Switch Attempt' },
        reason: 'Testing brand immutability guard',
        protectedPassword: adminPass,
      }),
    });
    assert.equal(adminBrandSwitch.status, 403, 'Admin edit must not allow switching certificate brand');

    // 10. Locking Scrap Route revokes Scrap Route access immediately WITHOUT logging out Maker
    const lockRes = await fetch(`${origin}/api/auth/scrap-route/lock`, {
      method: 'POST',
      headers: { 'X-Requested-With': 'XMLHttpRequest', Cookie: combinedCookie },
    });
    assert.equal(lockRes.status, 200);

    const srAfterLock = await fetch(
      `${origin}/api/certificates/next-numbers?brand=scrap_route&issueDate=2026-11-27`,
      { headers: { Cookie: sessionCookiePair, 'X-Requested-With': 'XMLHttpRequest' } }
    );
    assert.equal(srAfterLock.status, 403, 'Locked Scrap Route must reject SR requests');

    const psStillWorks = await fetch(
      `${origin}/api/certificates/next-numbers?brand=parivahan&issueDate=2026-11-27`,
      { headers: { Cookie: sessionCookiePair, 'X-Requested-With': 'XMLHttpRequest' } }
    );
    assert.equal(psStillWorks.status, 200, 'Locking Scrap Route must NOT log out the Maker session');

    // 11. Brute-force rate limiting on /api/auth/scrap-route/verify-pin (429 after 5 failed attempts)
    let rateLimited = false;
    for (let i = 0; i < 6; i++) {
      const attempt = await fetch(`${origin}/api/auth/scrap-route/verify-pin`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Requested-With': 'XMLHttpRequest',
          Cookie: sessionCookiePair,
        },
        body: JSON.stringify({ pin: `BAD-${i}` }),
      });
      if (attempt.status === 429) {
        rateLimited = true;
        break;
      }
      assert.equal(attempt.status, 401);
    }
    assert.equal(rateLimited, true, 'Scrap Route PIN endpoint must rate-limit repeated failed attempts (429)');

    // 12. Logout immediately invalidates the Remember Me 30-day session cookie server-side
    const logoutRes = await fetch(`${origin}/api/auth/logout`, {
      method: 'POST',
      headers: { 'X-Requested-With': 'XMLHttpRequest', Cookie: sessionCookiePair },
    });
    assert.equal(logoutRes.status, 200);
    const logoutCookies = extractCookies(logoutRes).join('\n');
    assert.ok(logoutCookies.includes('ps_session='), 'Logout must clear ps_session cookie');
    assert.ok(logoutCookies.includes('ps_sr_auth='), 'Logout must clear ps_sr_auth cookie');

    const afterLogout = await fetch(`${origin}/api/certificates/next-numbers?brand=parivahan`, {
      headers: { Cookie: sessionCookiePair, 'X-Requested-With': 'XMLHttpRequest' },
    });
    assert.equal(afterLogout.status, 401, 'Logged-out Remember Me cookie must be immediately rejected');
  } finally {
    await new Promise<void>((resolve) => srv.close(() => resolve()));
    for (const [k, v] of Object.entries(savedEnv)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    resetStoreForTesting();
  }
}

async function runDataProtectionIntegrityAndRecoveryTests(): Promise<void> {
  const crypto = await import('node:crypto');
  const { resetStoreForTesting, getStore } = await import('../src/server/store.js');
  const { runReadOnlyIntegrityAudit } = await import('../src/server/integrity.js');
  const { clearAllAuthFailures } = await import('../src/server/rateLimit.js');

  const savedEnv = {
    SCRAP_ROUTE_PIN: process.env.SCRAP_ROUTE_PIN,
    SCRAP_ROUTE_PIN_HASH: process.env.SCRAP_ROUTE_PIN_HASH,
    ADMIN_SESSION_SECRET: process.env.ADMIN_SESSION_SECRET,
  };

  const srPin = `SR-${crypto.randomBytes(4).toString('hex')}`;
  process.env.SCRAP_ROUTE_PIN = srPin;
  delete process.env.SCRAP_ROUTE_PIN_HASH;
  process.env.ADMIN_SESSION_SECRET = crypto.randomBytes(32).toString('hex');
  resetStoreForTesting();
  clearAllAuthFailures();

  const app = createApiApp();
  const srv = http.createServer(app);
  await new Promise<void>((resolve) => srv.listen(0, '127.0.0.1', resolve));
  const addr = srv.address();
  if (!addr || typeof addr === 'string') throw new Error('Failed to bind data protection test server');
  const origin = `http://127.0.0.1:${addr.port}`;

  const reqJson = async (
    p: string,
    opts: { method?: string; body?: unknown; token?: string; headers?: Record<string, string> } = {}
  ) => {
    const headers: Record<string, string> = {
      'X-Requested-With': 'XMLHttpRequest',
      ...(opts.headers ?? {}),
    };
    if (opts.body !== undefined) headers['Content-Type'] = 'application/json';
    if (opts.token) headers['Authorization'] = `Bearer ${opts.token}`;
    const res = await fetch(`${origin}${p}`, {
      method: opts.method ?? 'GET',
      headers,
      body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
    });
    const text = await res.text();
    let json: Record<string, unknown> = {};
    try {
      json = text ? (JSON.parse(text) as Record<string, unknown>) : {};
    } catch {
      json = { raw: text };
    }
    return { status: res.status, headers: res.headers, json, raw: text };
  };

  try {
    // 1. Bootstrap credentials
    const makerPass = 'MakerProtect#2026';
    const adminPass = 'AdminProtect#2026';
    const protPass = 'DeleteProtect#2026';
    const boot = await reqJson('/api/auth/bootstrap', {
      method: 'POST',
      body: {
        makerUsername: 'user-pscrappers',
        makerPassword: makerPass,
        mainAdminPassword: adminPass,
        protectedPassword: protPass,
      },
    });
    assert.equal(boot.status, 201);

    // 2. Login Maker (device A) + Login Maker (device B) to verify cross-device persistence
    const loginA = await reqJson('/api/auth/login', {
      method: 'POST',
      body: { username: 'user-pscrappers', password: makerPass },
    });
    assert.equal(loginA.status, 200);
    const makerTokenA = String(loginA.json.token);

    const loginB = await reqJson('/api/auth/login', {
      method: 'POST',
      body: { username: 'user-pscrappers', password: makerPass },
    });
    assert.equal(loginB.status, 200);
    const makerTokenB = String(loginB.json.token);

    // Unlock Scrap Route PIN for Maker A
    const pinRes = await reqJson('/api/auth/scrap-route/verify-pin', {
      method: 'POST',
      token: makerTokenA,
      body: { pin: srPin },
    });
    assert.equal(pinRes.status, 200);
    const srToken = String(pinRes.json.scrapRouteToken);

    // 3. Create Parivahan + Scrap Route certificates with post-write read-back verification
    const psCreate = await reqJson('/api/certificates', {
      method: 'POST',
      token: makerTokenA,
      headers: { 'Idempotency-Key': 'dp_ps_1' },
      body: {
        brand: 'parivahan',
        issueDate: '2026-11-27',
        handoverDate: '2026-11-26',
        ownerName: 'Original Parivahan Owner',
        ownerAddress: 'Sector 18, Gurugram',
        vehicleRegNumber: 'HR26DP1001',
        make: 'Hero MotoCorp',
        model: 'Splendor',
        manufactureYear: 2013,
        chassisNumber: 'MBLHA10DP00001001',
        engineNumber: 'HA10EDP0001001',
        unhideChassisEngine: false,
      },
    });
    assert.equal(psCreate.status, 201);
    assert.equal(psCreate.json.verifiedReadBack, true, 'Issuance must confirm post-write read-back verification');
    const psCert = psCreate.json.certificate as Record<string, unknown>;
    assert.ok(psCert.originalRecord, 'Immutable originalRecord (v1) must be stored on creation');

    // Network retry with same Idempotency-Key returns exact same record with zero duplicates
    const psRetry = await reqJson('/api/certificates', {
      method: 'POST',
      token: makerTokenA,
      headers: { 'Idempotency-Key': 'dp_ps_1' },
      body: {
        brand: 'parivahan',
        issueDate: '2026-11-27',
        handoverDate: '2026-11-26',
        ownerName: 'Original Parivahan Owner',
        vehicleRegNumber: 'HR26DP1001',
        make: 'Hero MotoCorp',
        model: 'Splendor',
        manufactureYear: 2013,
        chassisNumber: 'MBLHA10DP00001001',
        engineNumber: 'HA10EDP0001001',
      },
    });
    assert.equal(psRetry.status, 200);
    assert.equal(psRetry.json.idempotentReplay, true);
    assert.equal((psRetry.json.certificate as Record<string, unknown>).id, psCert.id);

    const srCreate = await reqJson('/api/certificates', {
      method: 'POST',
      token: makerTokenA,
      headers: { 'Idempotency-Key': 'dp_sr_1', 'X-Scrap-Route-Auth': srToken },
      body: {
        brand: 'scrap_route',
        issueDate: '2026-11-27',
        handoverDate: '2026-11-26',
        ownerName: 'Original Scrap Route Owner',
        vehicleRegNumber: 'HR26SR2002',
        make: 'Honda',
        model: 'Activa',
        manufactureYear: 2014,
        chassisNumber: 'ME4JF50DP00002002',
        engineNumber: 'JF50EDP0002002',
      },
    });
    assert.equal(srCreate.status, 201);
    assert.equal(srCreate.json.verifiedReadBack, true);
    const srCert = srCreate.json.certificate as Record<string, unknown>;

    // Cross-device persistence: Maker B sees both authoritative records immediately
    const recentB = await reqJson('/api/certificates/recent', { token: makerTokenB });
    assert.equal(recentB.status, 200);
    assert.equal((recentB.json.certificates as unknown[]).length, 2);

    // 4. Modify certificate -> preserves immutable v1 originalRecord, logs changedFields & append-only version doc
    const editRes = await reqJson(`/api/certificates/${psCert.id}`, {
      method: 'PUT',
      token: makerTokenA,
      body: {
        ownerName: 'Corrected Parivahan Owner',
        reason: 'Spelling correction from verified RC document',
      },
    });
    assert.equal(editRes.status, 200);
    const editedPs = editRes.json.certificate as Record<string, unknown>;
    assert.equal(editedPs.version, 2);
    const origSnap = editedPs.originalRecord as { version: number; data: { ownerName: string } };
    assert.equal(origSnap.version, 1);
    assert.equal(origSnap.data.ownerName, 'Original Parivahan Owner', 'Original v1 ownerName must remain immutable');

    // Public QR verification reflects v2 + originalIssuedAt + versionHistoryCount
    const verifyV2 = await reqJson(
      `/api/verify?certificateNumber=${encodeURIComponent(String(editedPs.certificateNumber))}&token=${encodeURIComponent(String(editedPs.qrToken))}`
    );
    assert.equal(verifyV2.status, 200);
    assert.equal(verifyV2.json.verified, true);
    assert.equal(verifyV2.json.version, 2);
    assert.equal(verifyV2.json.versionHistoryCount, 1);
    assert.ok(typeof verifyV2.json.originalIssuedAt === 'string');

    // 5. Maker CANNOT permanently delete (blocked 403), CAN only Archive (reversible)
    const makerPermBlock = await reqJson(`/api/certificates/${psCert.id}`, {
      method: 'DELETE',
      token: makerTokenA,
      body: { permanent: true, reason: 'Maker attempting permanent delete' },
    });
    assert.equal(makerPermBlock.status, 403, 'Maker must NEVER be able to permanently delete a certificate');

    const makerArchive = await reqJson(`/api/certificates/${psCert.id}`, {
      method: 'DELETE',
      token: makerTokenA,
      body: { reason: 'Archiving test certificate' },
    });
    assert.equal(makerArchive.status, 200);

    // Main Core Admin unlocks & inspects history, integrity monitor, archive restore, staging verify & export
    const adminUnlock = await reqJson('/api/auth/admin-unlock', {
      method: 'POST',
      body: { password: adminPass },
    });
    assert.equal(adminUnlock.status, 200);
    const adminToken = String(adminUnlock.json.token);

    // Owner-only version history endpoint returns immutable v1 + modification snapshot + append-only lifecycle events
    const historyRes = await reqJson(`/api/admin/certificates/${psCert.id}/history`, { token: adminToken });
    assert.equal(historyRes.status, 200);
    assert.equal((historyRes.json.originalRecord as { version: number }).version, 1);
    assert.equal((historyRes.json.versionHistory as unknown[]).length, 1);
    const appendOnly = historyRes.json.appendOnlyVersions as Array<{ event: string }>;
    assert.ok(appendOnly.some((e) => e.event === 'ISSUED'), 'Append-only versions must include ISSUED');
    assert.ok(appendOnly.some((e) => e.event === 'MODIFIED'), 'Append-only versions must include MODIFIED');
    assert.ok(appendOnly.some((e) => e.event === 'ARCHIVED'), 'Append-only versions must include ARCHIVED');

    // Restore archived certificate
    const restoreRes = await reqJson(`/api/admin/certificates/${psCert.id}/restore`, {
      method: 'POST',
      token: adminToken,
      body: { protectedPassword: protPass, reason: 'Restoring archived certificate' },
    });
    assert.equal(restoreRes.status, 200);
    assert.equal((restoreRes.json.certificate as Record<string, unknown>).status, 'ACTIVE');

    // 6. Bulk deletion payload is strictly rejected (400)
    const bulkBlock = await reqJson(`/api/admin/certificates/${srCert.id}`, {
      method: 'DELETE',
      token: adminToken,
      body: {
        ids: [psCert.id, srCert.id],
        deletePassword: protPass,
        reason: 'Bulk delete attempt must fail',
      },
    });
    assert.equal(bulkBlock.status, 400, 'Bulk delete payloads must be strictly rejected');

    // 7. Create verified backup -> run Isolated Staging Restore Verification -> run Owner JSON Export
    const bkpRes = await reqJson('/api/admin/backups/create', { method: 'POST', token: adminToken });
    assert.equal(bkpRes.status, 201);
    const backup = bkpRes.json.backup as { id: string; verified: boolean };
    assert.equal(backup.verified, true, 'Backup must pass post-write read-back verification');

    const stagingRes = await reqJson(`/api/admin/backups/${backup.id}/staging-verify`, {
      method: 'POST',
      token: adminToken,
    });
    assert.equal(stagingRes.status, 200);
    const staging = stagingRes.json.stagingResult as Record<string, unknown>;
    assert.equal(staging.checksumValid, true);
    assert.equal(staging.stagingRestoredCount, 2);
    assert.equal(staging.stagingParivahanCount, 1);
    assert.equal(staging.stagingScrapRouteCount, 1);
    assert.equal(staging.stagingIntegrityHealthy, true);
    assert.equal(staging.safeForProductionRecovery, true);

    const exportRes = await reqJson('/api/admin/export', { token: adminToken });
    assert.equal(exportRes.status, 200);
    assert.ok(exportRes.headers.get('x-export-sha256'), 'Owner export must include X-Export-SHA256 checksum header');
    assert.equal((exportRes.json.certificates as unknown[]).length, 2);

    // Maker blocked from integrity monitor & owner export (403)
    const makerMonitorBlock = await reqJson('/api/admin/integrity-monitor', { token: makerTokenA });
    assert.equal(makerMonitorBlock.status, 403);
    const makerExportBlock = await reqJson('/api/admin/export', { token: makerTokenA });
    assert.equal(makerExportBlock.status, 403);

    // 8. Read-Only Integrity Monitor reports healthy counts before corruption
    const monitorHealthy = await reqJson('/api/admin/integrity-monitor', { token: adminToken });
    assert.equal(monitorHealthy.status, 200);
    const reportHealthy = monitorHealthy.json.report as {
      healthy: boolean;
      readOnly: boolean;
      counts: {
        parivahanCertificates: number;
        scrapRouteCertificates: number;
        activeCertificates: number;
        modifiedCertificates: number;
        integrityMismatches: number;
      };
    };
    assert.equal(reportHealthy.readOnly, true);
    assert.equal(reportHealthy.healthy, true);
    assert.equal(reportHealthy.counts.parivahanCertificates, 1);
    assert.equal(reportHealthy.counts.scrapRouteCertificates, 1);
    assert.equal(reportHealthy.counts.activeCertificates, 2);
    assert.equal(reportHealthy.counts.modifiedCertificates, 1);
    assert.equal(reportHealthy.counts.integrityMismatches, 0);

    // 9. Integrity gate blocks permanent deletion when corruption exists, and read-only audit NEVER mutates the corrupted record
    const store = getStore();
    const srDoc = await store.getCertificateById(String(srCert.id));
    assert.ok(srDoc);
    const originalHash = srDoc.canonicalHash;
    await store.saveCertificate({ ...srDoc, canonicalHash: '0'.repeat(64) });

    const auditCorrupt = await runReadOnlyIntegrityAudit(store);
    assert.equal(auditCorrupt.healthy, false, 'Integrity audit must detect SHA-256 mismatch');
    assert.equal(auditCorrupt.counts.integrityMismatches, 1);
    const afterAuditDoc = await store.getCertificateById(String(srCert.id));
    assert.equal(
      afterAuditDoc?.canonicalHash,
      '0'.repeat(64),
      'Read-only integrity audit must NEVER automatically repair or mutate any record'
    );

    const blockedPermDelete = await reqJson(`/api/admin/certificates/${srCert.id}`, {
      method: 'DELETE',
      token: adminToken,
      body: {
        mainAdminPassword: adminPass,
        deletePassword: protPass,
        confirmCertificateNumber: String(srCert.certificateNumber),
        confirmPhrase: 'PERMANENT DELETE',
        reason: 'Testing integrity health gate on permanent delete',
        permanent: true,
      },
    });
    assert.equal(
      blockedPermDelete.status,
      409,
      'Permanent deletion must be blocked (409) when database integrity health check fails'
    );

    // Restore hash so integrity is healthy again, then verify permanent delete succeeds with verified safety backup
    await store.saveCertificate({ ...srDoc, canonicalHash: originalHash });
    const allowedPermDelete = await reqJson(`/api/admin/certificates/${srCert.id}`, {
      method: 'DELETE',
      token: adminToken,
      body: {
        mainAdminPassword: adminPass,
        deletePassword: protPass,
        confirmCertificateNumber: String(srCert.certificateNumber),
        confirmPhrase: 'PERMANENT DELETE',
        reason: 'Owner-authorized permanent delete after integrity verified healthy',
        permanent: true,
      },
    });
    assert.equal(allowedPermDelete.status, 200);
    assert.equal(allowedPermDelete.json.permanent, true);
    assert.ok(typeof allowedPermDelete.json.safetyBackupId === 'string');

    // Verify Scrap Route deleted number stays permanently reserved
    assert.equal(await store.isCertNumberReserved(String(srCert.certificateNumber)), true);
    assert.equal(await store.isScrappingRegReserved(String(srCert.scrappingRegNumber)), true);
  } finally {
    await new Promise<void>((resolve) => srv.close(() => resolve()));
    for (const [k, v] of Object.entries(savedEnv)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    resetStoreForTesting();
  }
}

async function runScrapRoutePinHardeningAndSessionPersistenceTests(): Promise<void> {
  const crypto = await import('node:crypto');
  const { resetStoreForTesting } = await import('../src/server/store.js');
  const { clearAllAuthFailures } = await import('../src/server/rateLimit.js');
  const { hashPassword } = await import('../src/server/crypto.js');
  resetStoreForTesting();
  clearAllAuthFailures();

  const savedEnv: Record<string, string | undefined> = {
    ADMIN_USERNAME: process.env.ADMIN_USERNAME,
    ADMIN_PASSWORD: process.env.ADMIN_PASSWORD,
    MAIN_ADMIN_PASSWORD: process.env.MAIN_ADMIN_PASSWORD,
    ADMIN_PROTECTED_PASSWORD: process.env.ADMIN_PROTECTED_PASSWORD,
    SCRAP_ROUTE_PIN: process.env.SCRAP_ROUTE_PIN,
    SCRAP_ROUTE_PIN_HASH: process.env.SCRAP_ROUTE_PIN_HASH,
  };

  delete process.env.ADMIN_USERNAME;
  delete process.env.ADMIN_PASSWORD;
  delete process.env.MAIN_ADMIN_PASSWORD;
  delete process.env.ADMIN_PROTECTED_PASSWORD;
  delete process.env.SCRAP_ROUTE_PIN;
  delete process.env.SCRAP_ROUTE_PIN_HASH;

  const makerPass = `SrPinMaker@${crypto.randomBytes(4).toString('hex')}`;
  const adminPass = `SrPinAdmin@${crypto.randomBytes(4).toString('hex')}`;
  const protPass = `SrPinProt@${crypto.randomBytes(4).toString('hex')}`;
  // Dynamically generated runtime PIN (never hardcoded in application code)
  const runtimeNumericPin = 1000 + crypto.randomInt(8999);
  const runtimePinStr = String(runtimeNumericPin);

  const capturedLogs: string[] = [];
  const origWarn = console.warn;
  console.warn = (...args: unknown[]) => {
    capturedLogs.push(args.map(String).join(' '));
  };

  const apiApp = createApiApp();
  const srv = http.createServer(apiApp);
  await new Promise<void>((resolve) => srv.listen(0, '127.0.0.1', resolve));
  const addr = srv.address();
  if (!addr || typeof addr === 'string') throw new Error('Failed to bind Scrap Route PIN test server');
  const origin = `http://127.0.0.1:${addr.port}`;

  const reqJson = async (
    path: string,
    opts?: {
      method?: string;
      token?: string;
      cookie?: string;
      headers?: Record<string, string>;
      body?: unknown;
    }
  ) => {
    const headers: Record<string, string> = {
      'X-Requested-With': 'XMLHttpRequest',
      ...(opts?.body !== undefined ? { 'Content-Type': 'application/json' } : {}),
      ...(opts?.token ? { Authorization: `Bearer ${opts.token}` } : {}),
      ...(opts?.cookie ? { Cookie: opts.cookie } : {}),
      ...(opts?.headers ?? {}),
    };
    const res = await fetch(`${origin}${path}`, {
      method: opts?.method ?? 'GET',
      headers,
      body: opts?.body !== undefined ? JSON.stringify(opts.body) : undefined,
    });
    const text = await res.text();
    return {
      status: res.status,
      headers: res.headers,
      rawText: text,
      json: text ? (JSON.parse(text) as Record<string, unknown>) : {},
    };
  };

  try {
    // Bootstrap credentials
    const boot = await reqJson('/api/auth/bootstrap', {
      method: 'POST',
      body: {
        makerUsername: 'user-pscrappers',
        makerPassword: makerPass,
        mainAdminPassword: adminPass,
        protectedPassword: protPass,
      },
    });
    assert.equal(boot.status, 201);

    // Sign in Maker with Remember Me (30-day session)
    const login = await reqJson('/api/auth/login', {
      method: 'POST',
      body: { username: 'user-pscrappers', password: makerPass, rememberMe: true },
    });
    assert.equal(login.status, 200);
    const makerToken = String(login.json.token);
    const makerSession = login.json.session as { expiresAt: number };
    const setCookies = login.headers.getSetCookie();
    const sessionCookie = setCookies.find((c) => c.startsWith('ps_session='))?.split(';')[0] ?? '';
    assert.ok(sessionCookie.startsWith('ps_session='), 'Maker login must set ps_session cookie');

    // 1. Missing SCRAP_ROUTE_PIN -> /auth/status reports false with no-store & verify-pin returns 503 SCRAP_ROUTE_PIN_UNCONFIGURED
    const statusMissing = await reqJson('/api/auth/status', { cookie: sessionCookie });
    assert.equal(statusMissing.status, 200);
    assert.equal(statusMissing.json.scrapRoutePinConfigured, false);
    assert.ok(
      String(statusMissing.headers.get('cache-control') || '').includes('no-store'),
      '/api/auth/status must set Cache-Control: no-store'
    );

    const verifyMissing = await reqJson('/api/auth/scrap-route/verify-pin', {
      method: 'POST',
      cookie: sessionCookie,
      body: { pin: runtimePinStr },
    });
    assert.equal(verifyMissing.status, 503);
    assert.equal(verifyMissing.json.code, 'SCRAP_ROUTE_PIN_UNCONFIGURED');

    // 2. Unauthorized direct requests to Scrap Route endpoints must be strictly rejected (403)
    const directNext = await reqJson('/api/certificates/next-numbers?brand=scrap_route', {
      cookie: sessionCookie,
    });
    assert.equal(directNext.status, 403);
    assert.equal(directNext.json.code, 'SCRAP_ROUTE_PIN_REQUIRED');

    const directCreate = await reqJson('/api/certificates', {
      method: 'POST',
      cookie: sessionCookie,
      headers: { 'Idempotency-Key': 'sr_pin_unauth_1' },
      body: {
        brand: 'scrap_route',
        issueDate: '2026-11-28',
        handoverDate: '2026-11-28',
        ownerName: 'Blocked Owner',
        vehicleRegNumber: 'DL01SR0001',
        make: 'Maruti Suzuki',
        model: 'Alto',
        manufactureYear: 2012,
        chassisNumber: 'MA3EJKD1S00999001',
        engineNumber: 'F8DN999001',
      },
    });
    assert.equal(directCreate.status, 403);
    assert.equal(directCreate.json.code, 'SCRAP_ROUTE_PIN_REQUIRED');

    // 3. Configure SCRAP_ROUTE_PIN with BOM, quotes, whitespace & literal escaped \n AND set a stale different SCRAP_ROUTE_PIN_HASH
    // SCRAP_ROUTE_PIN must strictly take precedence over SCRAP_ROUTE_PIN_HASH!
    process.env.SCRAP_ROUTE_PIN = `\uFEFF  "${runtimePinStr}\\n"  `;
    process.env.SCRAP_ROUTE_PIN_HASH = hashPassword('9999-stale-different-pin');

    // Wrong PIN returns 401 SCRAP_ROUTE_PIN_INVALID without signing out Maker or logging the PIN
    const wrongPin = await reqJson('/api/auth/scrap-route/verify-pin', {
      method: 'POST',
      cookie: sessionCookie,
      body: { pin: '0000' },
    });
    assert.equal(wrongPin.status, 401);
    assert.equal(wrongPin.json.code, 'SCRAP_ROUTE_PIN_INVALID');
    assert.equal(
      wrongPin.rawText.includes(runtimePinStr),
      false,
      'API error response must never expose configured PIN'
    );

    // Maker session must still be active after failed PIN attempt
    const stillLoggedIn = await reqJson('/api/auth/status', { cookie: sessionCookie });
    assert.equal(stillLoggedIn.status, 200);
    assert.ok(stillLoggedIn.json.session, 'Failed Scrap Route PIN must never sign out the Maker');
    assert.equal(stillLoggedIn.json.scrapRoutePinConfigured, true);
    assert.equal(stillLoggedIn.json.scrapRouteAuthorized, false);

    // 4. Correct PIN (sent as numeric JSON AND also tested with whitespace) succeeds & binds to full 30-day session lifetime
    const verifyNumeric = await reqJson('/api/auth/scrap-route/verify-pin', {
      method: 'POST',
      cookie: sessionCookie,
      body: { pin: runtimeNumericPin },
    });
    assert.equal(verifyNumeric.status, 200, `Expected 200 for normalized SCRAP_ROUTE_PIN, got ${verifyNumeric.status}: ${verifyNumeric.rawText}`);
    assert.equal(verifyNumeric.json.authorized, true);
    assert.ok(typeof verifyNumeric.json.message === 'string' && verifyNumeric.json.message.length > 10);
    assert.equal(
      verifyNumeric.json.expiresAt,
      makerSession.expiresAt,
      'Scrap Route authorization expiry must stay active for the full authenticated session lifetime'
    );
    const twentyNineDaysMs = 29 * 24 * 60 * 60 * 1000;
    assert.ok(
      Number(verifyNumeric.json.expiresAt) - Date.now() > twentyNineDaysMs,
      'Remember Me session must NOT expire Scrap Route authorization after 2 hours'
    );

    // Verify ps_sr_auth cookie is set and /api/auth/status reflects scrapRouteAuthorized: true (even with ONLY ps_session cookie via server session store!)
    const srCookies = verifyNumeric.headers.getSetCookie();
    const srCookie = srCookies.find((c) => c.startsWith('ps_sr_auth='))?.split(';')[0] ?? '';
    assert.ok(srCookie.startsWith('ps_sr_auth='), 'Verify PIN must set HttpOnly ps_sr_auth cookie');

    const statusAfterUnlock = await reqJson('/api/auth/status', { cookie: sessionCookie });
    assert.equal(statusAfterUnlock.status, 200);
    assert.equal(
      statusAfterUnlock.json.scrapRouteAuthorized,
      true,
      'Reloading /api/auth/status with valid session must remain unlocked without re-asking for PIN'
    );

    // 5. Switch freely between Parivahan & Scrap Route candidate numbers and certificate creation
    const psNext = await reqJson('/api/certificates/next-numbers?brand=parivahan', {
      cookie: sessionCookie,
    });
    assert.equal(psNext.status, 200);
    assert.ok(String(psNext.json.certificateNumber).startsWith('PS/'));

    const srNext = await reqJson('/api/certificates/next-numbers?brand=scrap_route', {
      cookie: `${sessionCookie}; ${srCookie}`,
    });
    assert.equal(srNext.status, 200);
    assert.ok(/^SR\/\d{2}\/R\d{7}$/.test(String(srNext.json.certificateNumber)));
    assert.ok(/^SR-REG-\d{6}$/.test(String(srNext.json.scrappingRegNumber)));

    // Create Scrap Route certificate using cookie-only session (matching browser behavior)
    const srCreate = await reqJson('/api/certificates', {
      method: 'POST',
      cookie: `${sessionCookie}; ${srCookie}`,
      headers: { 'Idempotency-Key': 'sr_pin_ok_1' },
      body: {
        brand: 'scrap_route',
        issueDate: '2026-11-28',
        handoverDate: '2026-11-28',
        ownerName: 'Scrap Route Verified Owner',
        vehicleRegNumber: 'HR26SR7788',
        make: 'Hyundai',
        model: 'i10',
        manufactureYear: 2013,
        chassisNumber: 'MALAN51BLDM778899',
        engineNumber: 'G4HGDM778899',
        certificateNumber: srNext.json.certificateNumber,
        scrappingRegNumber: srNext.json.scrappingRegNumber,
      },
    });
    assert.equal(srCreate.status, 201);
    const srCert = srCreate.json.certificate as Record<string, unknown>;
    assert.equal(srCert.brand, 'scrap_route');
    assert.ok(/^SR\/\d{2}\/R\d{7}$/.test(String(srCert.certificateNumber)));
    assert.ok(/^SR-REG-\d{6}$/.test(String(srCert.scrappingRegNumber)));

    // Public QR + SHA-256 verification succeeds for Scrap Route certificate
    const verifySr = await reqJson(
      `/api/verify?certificateNumber=${encodeURIComponent(String(srCert.certificateNumber))}&token=${encodeURIComponent(String(srCert.qrToken))}`
    );
    assert.equal(verifySr.status, 200);
    assert.equal(verifySr.json.verified, true);
    assert.equal(verifySr.json.integrityMatch, true);
    assert.equal(verifySr.json.brand, 'scrap_route');

    // Parivahan certificate issuance continues working seamlessly with same session
    const psCreate = await reqJson('/api/certificates', {
      method: 'POST',
      cookie: sessionCookie,
      headers: { 'Idempotency-Key': 'ps_pin_ok_1' },
      body: {
        brand: 'parivahan',
        issueDate: '2026-11-28',
        handoverDate: '2026-11-28',
        ownerName: 'Parivahan Unchanged Owner',
        vehicleRegNumber: 'DL03PS5544',
        make: 'Honda',
        model: 'City',
        manufactureYear: 2014,
        chassisNumber: 'MAKGM2520EN554433',
        engineNumber: 'L15A7554433',
      },
    });
    assert.equal(psCreate.status, 201);
    assert.ok(String((psCreate.json.certificate as Record<string, unknown>).certificateNumber).startsWith('PS/'));

    // 6. Test scrypt$ hash mode in SCRAP_ROUTE_PIN + malformed scrypt$ error handling + escaped scrypt\$ support
    process.env.SCRAP_ROUTE_PIN = 'scrypt$bad_salt$invalid';
    const invalidStatus = await reqJson('/api/auth/status');
    assert.equal(invalidStatus.status, 200);
    assert.equal(invalidStatus.json.scrapRoutePinStatus, 'invalid_format');
    assert.equal(invalidStatus.json.scrapRoutePinConfigured, false);

    const invalidHashRes = await reqJson('/api/auth/scrap-route/verify-pin', {
      method: 'POST',
      token: makerToken,
      body: { pin: runtimePinStr },
    });
    assert.equal(invalidHashRes.status, 500);
    assert.equal(invalidHashRes.json.code, 'SCRAP_ROUTE_PIN_INVALID_CONFIG');

    const validScryptPinHash = hashPassword(runtimePinStr);
    process.env.SCRAP_ROUTE_PIN = validScryptPinHash.replace(/\$/g, '\\$');
    const escapedScryptOk = await reqJson('/api/auth/scrap-route/verify-pin', {
      method: 'POST',
      token: makerToken,
      body: { pin: `  ${runtimePinStr}  ` },
    });
    assert.equal(escapedScryptOk.status, 200);
    assert.equal(escapedScryptOk.json.authorized, true);

    process.env.SCRAP_ROUTE_PIN = validScryptPinHash;
    const scryptOk = await reqJson('/api/auth/scrap-route/verify-pin', {
      method: 'POST',
      token: makerToken,
      body: { pin: `  ${runtimePinStr}  ` },
    });
    assert.equal(scryptOk.status, 200);
    assert.equal(scryptOk.json.authorized, true);

    // 7. Owner-only /api/admin/config-health RBAC & secret-free verification
    const unauthHealth = await reqJson('/api/admin/config-health');
    assert.equal(unauthHealth.status, 401, 'Unauthenticated /api/admin/config-health must be 401');
    const makerHealth = await reqJson('/api/admin/config-health', { token: makerToken });
    assert.equal(makerHealth.status, 403, 'Maker must be blocked (403) from /api/admin/config-health');

    // 8. Logout revokes Maker session and Scrap Route authorization
    const logoutRes = await reqJson('/api/auth/logout', {
      method: 'POST',
      cookie: `${sessionCookie}; ${srCookie}`,
    });
    assert.equal(logoutRes.status, 200);

    const afterLogout = await reqJson('/api/certificates/next-numbers?brand=scrap_route', {
      cookie: `${sessionCookie}; ${srCookie}`,
    });
    assert.equal(afterLogout.status, 401);

    // 9. Main Core Admin unlock remains completely unaffected & can read secret-free /api/admin/config-health
    const adminUnlock = await reqJson('/api/auth/admin-unlock', {
      method: 'POST',
      body: { password: adminPass },
    });
    assert.equal(adminUnlock.status, 200);
    const adminToken = String(adminUnlock.json.token);

    const adminConfigHealth = await reqJson('/api/admin/config-health', { token: adminToken });
    assert.equal(adminConfigHealth.status, 200);
    const ch = adminConfigHealth.json as Record<string, Record<string, unknown>>;
    assert.equal(ch.mainAdminCredentialSource.status, 'configured');
    assert.equal(ch.mainAdminHashFormat.status, 'valid');
    assert.equal(ch.scrapRoutePin.status, 'configured');
    assert.equal(ch.scrapRoutePin.sourceEnvVar, 'SCRAP_ROUTE_PIN');
    assert.equal(ch.scrapRoutePin.mode, 'scrypt');
    assert.ok(
      ch.sessionSigningSecret.status === 'configured' || ch.sessionSigningSecret.status === 'missing'
    );
    assert.ok(
      ch.databaseConnection.status === 'connected' || ch.databaseConnection.status === 'failed'
    );

    const serializedHealth = JSON.stringify(adminConfigHealth.json);
    assert.equal(serializedHealth.includes(runtimePinStr), false, 'config-health must never leak PIN');
    assert.equal(serializedHealth.includes(adminPass), false, 'config-health must never leak Main Admin password');
    assert.equal(serializedHealth.includes('scrypt$'), false, 'config-health must never leak any scrypt hash');

    // 10. Verify no PIN value ever leaked to server diagnostic logs
    assert.equal(
      capturedLogs.some((line) => line.includes(runtimePinStr)),
      false,
      'Diagnostic logs must NEVER expose the configured or submitted Scrap Route PIN'
    );
  } finally {
    console.warn = origWarn;
    await new Promise<void>((resolve) => srv.close(() => resolve()));
    for (const [k, v] of Object.entries(savedEnv)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    clearAllAuthFailures();
    resetStoreForTesting();
  }
}

async function runPermanentRegistryTwentyScenariosTest(): Promise<void> {
  const crypto = await import('node:crypto');
  const { getStore, resetStoreForTesting } = await import('../src/server/store.js');
  const { hashPassword, normalizeVehicleRegNumber } = await import('../src/server/crypto.js');
  const { runReadOnlyIntegrityAudit, verifyBackupInStaging } = await import(
    '../src/server/integrity.js'
  );
  const { clearAllAuthFailures } = await import('../src/server/rateLimit.js');
  const { assertAuthoritativeCertificateRecord, buildCertificatePdfDoc } = await import(
    '../src/lib/pdfGenerator.js'
  );

  const savedEnv = {
    SCRAP_ROUTE_PIN: process.env.SCRAP_ROUTE_PIN,
    ADMIN_SESSION_SECRET: process.env.ADMIN_SESSION_SECRET,
  };

  resetStoreForTesting();
  clearAllAuthFailures();

  const runtimePin = `SR-${crypto.randomBytes(3).toString('hex')}`;
  const makerPass = `MakerPerm#${crypto.randomBytes(3).toString('hex')}`;
  const adminPass = `MainPerm#${crypto.randomBytes(3).toString('hex')}`;
  const protectedPass = `ProtPerm#${crypto.randomBytes(3).toString('hex')}`;
  process.env.SCRAP_ROUTE_PIN = runtimePin;
  process.env.ADMIN_SESSION_SECRET = crypto.randomBytes(24).toString('hex');

  const store = getStore();
  const nowIso = new Date().toISOString();
  await store.saveCredentials({
    makerUsername: 'pscrappers',
    makerPasswordHash: hashPassword(makerPass),
    mainAdminPasswordHash: hashPassword(adminPass),
    protectedPasswordHash: hashPassword(protectedPass),
    deletePasswordHash: hashPassword(protectedPass),
    sessionVersion: 1,
    bootstrappedAt: nowIso,
    updatedAt: nowIso,
  });

  const app = createApiApp();
  const srv = http.createServer(app);
  await new Promise<void>((resolve) => srv.listen(0, '127.0.0.1', resolve));
  const addr = srv.address();
  if (!addr || typeof addr === 'string') {
    throw new Error('Failed to bind Section 12 staging server');
  }
  const origin = `http://127.0.0.1:${addr.port}`;

  async function req(
    path: string,
    opts: {
      method?: string;
      body?: unknown;
      token?: string;
      cookie?: string;
      headers?: Record<string, string>;
    } = {}
  ): Promise<{ status: number; json: Record<string, unknown>; setCookies: string[] }> {
    const headers: Record<string, string> = {
      'X-Requested-With': 'XMLHttpRequest',
      ...(opts.headers ?? {}),
    };
    if (opts.body !== undefined) headers['Content-Type'] = 'application/json';
    if (opts.token) headers['Authorization'] = `Bearer ${opts.token}`;
    if (opts.cookie) headers['Cookie'] = opts.cookie;
    const res = await fetch(`${origin}${path}`, {
      method: opts.method ?? 'GET',
      headers,
      body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
    });
    const setCookies =
      typeof (res.headers as unknown as { getSetCookie?: () => string[] }).getSetCookie === 'function'
        ? (res.headers as unknown as { getSetCookie: () => string[] }).getSetCookie()
        : [];
    const json = (await res.json()) as Record<string, unknown>;
    return { status: res.status, json, setCookies };
  }

  try {
    // Authenticate Maker & Main Core Admin
    const makerLogin = await req('/api/auth/login', {
      method: 'POST',
      body: { username: 'pscrappers', password: makerPass },
    });
    assert.equal(makerLogin.status, 200);
    const makerToken = String(makerLogin.json.token);

    const adminUnlock = await req('/api/auth/admin-unlock', {
      method: 'POST',
      body: { password: adminPass },
    });
    assert.equal(adminUnlock.status, 200);
    const adminToken = String(adminUnlock.json.token);

    // Unlock Scrap Route PIN for Maker
    const srUnlock = await req('/api/auth/scrap-route/verify-pin', {
      method: 'POST',
      token: makerToken,
      body: { pin: runtimePin },
    });
    assert.equal(srUnlock.status, 200);
    const srCookie = srUnlock.setCookies
      .map((c) => c.split(';')[0])
      .find((c) => c.startsWith('ps_sr_auth='));
    assert.ok(srCookie, 'Scrap Route authorization cookie must be issued');

    // =========================================================================
    // TEST 1: Issue 20 consecutive certificates for different customers/vehicles -> zero cross-contamination
    // =========================================================================
    const twentyCerts: Array<Record<string, unknown>> = [];
    const seenCertNumbers = new Set<string>();
    const seenRegNumbers = new Set<string>();
    const seenVehicleRegs = new Set<string>();
    for (let i = 1; i <= 20; i++) {
      const reg = `DL${String(i).padStart(2, '0')}AB${String(1000 + i)}`;
      const owner = `Distinct Customer ${i}`;
      const chassis = `MA3EJKD1S00${String(100000 + i)}`;
      const engine = `K12MN${String(200000 + i)}`;
      const res = await req('/api/certificates', {
        method: 'POST',
        token: makerToken,
        headers: { 'Idempotency-Key': `perm_20_cert_${i}` },
        body: {
          brand: 'parivahan',
          issueDate: '2026-11-28',
          handoverDate: '2026-11-28',
          ownerName: owner,
          ownerAddress: `Plot ${i}, Sector ${i}, New Delhi`,
          vehicleRegNumber: reg,
          make: i % 2 === 0 ? 'Honda' : 'Maruti Suzuki',
          model: `Model-${i}`,
          manufactureYear: 2005 + (i % 15),
          chassisNumber: chassis,
          engineNumber: engine,
        },
      });
      assert.equal(res.status, 201, `Certificate #${i} must issue cleanly`);
      const cert = res.json.certificate as Record<string, unknown>;
      assert.equal(cert.ownerName, owner, 'Customer name must never cross-contaminate');
      assert.equal(cert.vehicleRegNumber, reg, 'Vehicle reg must match exact input');
      assert.equal(cert.normalizedVehicleRegNumber, normalizeVehicleRegNumber(reg));
      assert.equal(cert.chassisNumber, chassis, 'Chassis number must match exact input');
      assert.equal(cert.engineNumber, engine, 'Engine number must match exact input');
      assert.equal(cert.brand, 'parivahan');
      assert.ok(typeof cert.pdfStoragePath === 'string' && String(cert.pdfStoragePath).includes(String(cert.id)));
      assert.equal((cert.pdfVersions as unknown[]).length, 1);
      assert.equal(seenCertNumbers.has(String(cert.certificateNumber)), false);
      assert.equal(seenRegNumbers.has(String(cert.scrappingRegNumber)), false);
      assert.equal(seenVehicleRegs.has(String(cert.normalizedVehicleRegNumber)), false);
      seenCertNumbers.add(String(cert.certificateNumber));
      seenRegNumbers.add(String(cert.scrappingRegNumber));
      seenVehicleRegs.add(String(cert.normalizedVehicleRegNumber));
      twentyCerts.push(cert);
    }

    // =========================================================================
    // TEST 2: Duplicate vehicle registration blocked (including formatting/spacing/case variations)
    // =========================================================================
    const firstCert = twentyCerts[0];
    const checkDup = await req(
      `/api/certificates/check-registration?vehicleRegNumber=${encodeURIComponent('  dl-01 ab 1001  ')}`,
      { token: makerToken }
    );
    assert.equal(checkDup.status, 200);
    assert.equal(checkDup.json.duplicate, true, 'Normalized check must detect formatting variations');
    assert.equal(
      (checkDup.json.match as Record<string, unknown>).existingCertificateNumber,
      firstCert.certificateNumber
    );

    const dupBlock = await req('/api/certificates', {
      method: 'POST',
      token: makerToken,
      headers: { 'Idempotency-Key': 'dup_block_auto_1' },
      body: {
        brand: 'parivahan',
        issueDate: '2026-11-28',
        handoverDate: '2026-11-28',
        ownerName: 'Second Attempt Owner',
        vehicleRegNumber: 'dl-01-ab 1001',
        make: 'Hyundai',
        model: 'i10',
        manufactureYear: 2011,
        chassisNumber: 'MALAA51HRBM999999',
        engineNumber: 'G4HG999999',
      },
    });
    assert.equal(dupBlock.status, 409, 'Automatic duplicate registration issuance must be blocked with HTTP 409');
    assert.equal(dupBlock.json.code, 'DUPLICATE_VEHICLE_REGISTRATION');
    assert.equal(
      (dupBlock.json.existingCertificate as Record<string, unknown>).existingCertificateNumber,
      firstCert.certificateNumber
    );

    // =========================================================================
    // TEST 3: Owner-authorized duplicate registration exception workflow (preserves original record untouched)
    // =========================================================================
    const badOwnerPassOverride = await req('/api/certificates', {
      method: 'POST',
      token: makerToken,
      headers: { 'Idempotency-Key': 'dup_override_bad_pass' },
      body: {
        brand: 'parivahan',
        issueDate: '2026-11-28',
        handoverDate: '2026-11-28',
        ownerName: 'Override Attempt Owner',
        vehicleRegNumber: 'DL-01-AB-1001',
        make: 'Hyundai',
        model: 'i10',
        manufactureYear: 2011,
        chassisNumber: 'MALAA51HRBM888888',
        engineNumber: 'G4HG888888',
        duplicateOverride: {
          ownerPassword: 'WrongMainPassword',
          reason: 'Authorized verified re-scrapping exception after court order',
          acknowledgedCertificateNumber: String(firstCert.certificateNumber),
        },
      },
    });
    assert.equal(badOwnerPassOverride.status, 403, 'Wrong Main Core Admin password must fail override');

    const badAckOverride = await req('/api/certificates', {
      method: 'POST',
      token: makerToken,
      headers: { 'Idempotency-Key': 'dup_override_bad_ack' },
      body: {
        brand: 'parivahan',
        issueDate: '2026-11-28',
        handoverDate: '2026-11-28',
        ownerName: 'Override Attempt Owner',
        vehicleRegNumber: 'DL-01-AB-1001',
        make: 'Hyundai',
        model: 'i10',
        manufactureYear: 2011,
        chassisNumber: 'MALAA51HRBM888888',
        engineNumber: 'G4HG888888',
        duplicateOverride: {
          ownerPassword: adminPass,
          reason: 'Authorized verified re-scrapping exception after court order',
          acknowledgedCertificateNumber: 'PS/26/R0000000',
        },
      },
    });
    assert.equal(badAckOverride.status, 400, 'Mismatched acknowledged cert number must be rejected');

    const validOverride = await req('/api/certificates', {
      method: 'POST',
      token: makerToken,
      headers: { 'Idempotency-Key': 'dup_override_valid_1' },
      body: {
        brand: 'parivahan',
        issueDate: '2026-11-28',
        handoverDate: '2026-11-28',
        ownerName: 'Verified Exception Owner',
        vehicleRegNumber: 'DL-01-AB-1001',
        make: 'Hyundai',
        model: 'i10',
        manufactureYear: 2011,
        chassisNumber: 'MALAA51HRBM888888',
        engineNumber: 'G4HG888888',
        duplicateOverride: {
          ownerPassword: adminPass,
          reason: 'Verified owner-approved duplicate registration exception per RC re-assignment',
          acknowledgedCertificateNumber: String(firstCert.certificateNumber),
        },
      },
    });
    assert.equal(validOverride.status, 201, 'Owner-authorized duplicate registration exception must succeed');
    const overrideCert = validOverride.json.certificate as Record<string, unknown>;
    assert.notEqual(overrideCert.id, firstCert.id, 'Exception must create a new separate document');
    assert.notEqual(overrideCert.certificateNumber, firstCert.certificateNumber, 'Exception must receive a fresh cert number');
    assert.equal(overrideCert.duplicateOverrideOfCertificateNumber, firstCert.certificateNumber);

    // Original record must remain 100% untouched
    const origAfterOverride = await store.getCertificateById(String(firstCert.id));
    assert.ok(origAfterOverride);
    assert.equal(origAfterOverride.ownerName, 'Distinct Customer 1');
    assert.equal(origAfterOverride.canonicalHash, firstCert.canonicalHash);
    const regRegistryEntry = await store.getVehicleRegistrationRecord(
      normalizeVehicleRegNumber(String(firstCert.vehicleRegNumber))
    );
    assert.ok(regRegistryEntry);
    assert.equal(regRegistryEntry.certificateId, firstCert.id, 'Primary registry pointer must still point to original cert');
    assert.ok(regRegistryEntry.exceptionCertificateIds?.includes(String(overrideCert.id)));

    // =========================================================================
    // TEST 4: Concurrent certificate issuance -> zero duplicate cert numbers or reg numbers
    // =========================================================================
    const concurrentResults = await Promise.all(
      [1, 2, 3, 4, 5].map((idx) =>
        req('/api/certificates', {
          method: 'POST',
          token: makerToken,
          headers: { 'Idempotency-Key': `concurrent_perm_${idx}` },
          body: {
            brand: 'parivahan',
            issueDate: '2026-11-28',
            handoverDate: '2026-11-28',
            ownerName: `Concurrent Customer ${idx}`,
            vehicleRegNumber: `MH12CC${String(5000 + idx)}`,
            make: 'Tata Motors',
            model: `Indica-${idx}`,
            manufactureYear: 2010,
            chassisNumber: `MAT601465AP${String(500000 + idx)}`,
            engineNumber: `475IDI${String(600000 + idx)}`,
          },
        })
      )
    );
    for (const r of concurrentResults) {
      assert.equal(r.status, 201);
      const c = r.json.certificate as Record<string, unknown>;
      assert.equal(seenCertNumbers.has(String(c.certificateNumber)), false);
      assert.equal(seenRegNumbers.has(String(c.scrappingRegNumber)), false);
      seenCertNumbers.add(String(c.certificateNumber));
      seenRegNumbers.add(String(c.scrappingRegNumber));
    }

    // =========================================================================
    // TEST 5: Reload / re-login persistence -> authoritative records loaded identically
    // =========================================================================
    const reloginMaker = await req('/api/auth/login', {
      method: 'POST',
      body: { username: 'pscrappers', password: makerPass },
    });
    assert.equal(reloginMaker.status, 200);
    const freshMakerToken = String(reloginMaker.json.token);
    const latestConcurrentCert = concurrentResults[4].json.certificate as Record<string, unknown>;
    const fetchedLatestByMaker = await req(`/api/certificates/${String(latestConcurrentCert.id)}`, {
      token: freshMakerToken,
    });
    assert.equal(fetchedLatestByMaker.status, 200);
    assert.equal(
      (fetchedLatestByMaker.json.certificate as Record<string, unknown>).canonicalHash,
      latestConcurrentCert.canonicalHash
    );
    const olderBlockedForMaker = await req(`/api/certificates/${String(firstCert.id)}`, {
      token: freshMakerToken,
    });
    assert.equal(olderBlockedForMaker.status, 403, 'Maker must remain scoped to latest 5 certificates');
    const fetchedFirstByAdmin = await req(`/api/certificates/${String(firstCert.id)}`, {
      token: adminToken,
    });
    assert.equal(fetchedFirstByAdmin.status, 200);
    assert.equal(
      (fetchedFirstByAdmin.json.certificate as Record<string, unknown>).canonicalHash,
      firstCert.canonicalHash
    );

    // =========================================================================
    // TEST 19 (paired early for Test 6): Parivahan & Scrap Route brand independence
    // =========================================================================
    const srIssue = await req('/api/certificates', {
      method: 'POST',
      token: makerToken,
      cookie: srCookie,
      headers: { 'Idempotency-Key': 'perm_sr_brand_1' },
      body: {
        brand: 'scrap_route',
        issueDate: '2026-11-28',
        handoverDate: '2026-11-28',
        ownerName: 'Scrap Route Permanent Owner',
        vehicleRegNumber: 'KA01SR7788',
        make: 'Bajaj',
        model: 'Pulsar 150',
        manufactureYear: 2013,
        chassisNumber: 'MD2A11CZ0DWE77889',
        engineNumber: 'DHZCDW77889',
      },
    });
    assert.equal(srIssue.status, 201);
    const srCert = srIssue.json.certificate as Record<string, unknown>;
    assert.equal(srCert.brand, 'scrap_route');
    assert.ok(String(srCert.certificateNumber).startsWith('SR/'));
    assert.ok(String(srCert.scrappingRegNumber).startsWith('SR-REG-'));

    // =========================================================================
    // TEST 6: Public verification for active Parivahan & Scrap Route certificates
    // =========================================================================
    const verifyPs = await req(
      `/api/verify?certificateNumber=${encodeURIComponent(String(firstCert.certificateNumber))}&token=${encodeURIComponent(String(firstCert.qrToken))}`
    );
    assert.equal(verifyPs.status, 200);
    assert.equal(verifyPs.json.verified, true);
    assert.equal(verifyPs.json.brand, 'parivahan');

    const verifySr = await req(
      `/api/verify?certificateNumber=${encodeURIComponent(String(srCert.certificateNumber))}&token=${encodeURIComponent(String(srCert.qrToken))}`
    );
    assert.equal(verifySr.status, 200);
    assert.equal(verifySr.json.verified, true);
    assert.equal(verifySr.json.brand, 'scrap_route');

    // =========================================================================
    // TEST 7: Public verification for non-existent certificate -> HTTP 404 NOT FOUND
    // =========================================================================
    const verifyMissing = await req('/api/verify?certificateNumber=PS%2F99%2FR9999999');
    assert.equal(verifyMissing.status, 404);
    assert.equal(verifyMissing.json.found, false);
    assert.equal(verifyMissing.json.verified, false);
    assert.equal(verifyMissing.json.unavailable, false);

    // Fetch Maker's authoritative latest-5 list (just like the UI) for Maker edit/archive tests
    const makerRecent = await req('/api/certificates/recent', { token: freshMakerToken });
    assert.equal(makerRecent.status, 200);
    const makerRecentParivahan = (makerRecent.json.certificates as Array<Record<string, unknown>>).filter(
      (c) => c.brand === 'parivahan'
    );
    assert.ok(makerRecentParivahan.length >= 2, 'Maker recent list should have at least 2 Parivahan certs');

    // =========================================================================
    // TEST 9 & 10: Modify certificate -> originalRecord preserved, exact fieldDiffs, pdfVersions v1+v2, public verify shows updated version
    // =========================================================================
    const certToEdit = makerRecentParivahan[0];
    const originalOwnerToEdit = String(certToEdit.ownerName);
    const editRes = await req(`/api/certificates/${String(certToEdit.id)}`, {
      method: 'PUT',
      token: freshMakerToken,
      body: {
        ownerName: `${originalOwnerToEdit} Corrected`,
        remarks: 'Updated spelling per Aadhaar',
        reason: 'Customer name spelling correction',
      },
    });
    assert.equal(editRes.status, 200);
    const edited = editRes.json.certificate as Record<string, unknown>;
    assert.equal(edited.version, 2);
    assert.equal(
      ((edited.originalRecord as Record<string, unknown>).data as Record<string, unknown>).ownerName,
      originalOwnerToEdit,
      'Original version 1 data must remain immutable forever'
    );
    const vh = edited.versionHistory as Array<Record<string, unknown>>;
    assert.equal(vh.length, 1);
    const diffs = vh[0].fieldDiffs as Array<Record<string, unknown>>;
    assert.ok(Array.isArray(diffs) && diffs.some((d) => d.field === 'ownerName' && d.oldValue === originalOwnerToEdit && d.newValue === `${originalOwnerToEdit} Corrected`));
    const pdfVersions = edited.pdfVersions as Array<Record<string, unknown>>;
    assert.equal(pdfVersions.length, 2, 'PDF version history must preserve v1 and append v2');
    assert.equal(pdfVersions[0].version, 1);
    assert.equal(pdfVersions[1].version, 2);

    const verifyEdited = await req(
      `/api/verify?certificateNumber=${encodeURIComponent(String(edited.certificateNumber))}&token=${encodeURIComponent(String(edited.qrToken))}`
    );
    assert.equal(verifyEdited.status, 200);
    assert.equal(verifyEdited.json.verified, true);
    assert.equal(verifyEdited.json.ownerName, `${originalOwnerToEdit} Corrected`);
    assert.equal(verifyEdited.json.version, 2);

    // =========================================================================
    // TEST 8 & 11 & 12: Maker permanent delete blocked (403); Maker archive succeeds -> searchable as ARCHIVED (never VERIFIED)
    // =========================================================================
    const certToArchive = makerRecentParivahan[1];
    const makerPermBlocked = await req(`/api/certificates/${String(certToArchive.id)}`, {
      method: 'DELETE',
      token: freshMakerToken,
      body: { permanent: true }, // Maker must NEVER be able to permanently delete
    });
    assert.equal(makerPermBlocked.status, 403, 'Maker permanent:true delete attempt must be rejected with 403');

    const makerArchive = await req(`/api/certificates/${String(certToArchive.id)}`, {
      method: 'DELETE',
      token: freshMakerToken,
      body: { reason: 'Customer requested archiving of duplicate filing' },
    });
    assert.equal(makerArchive.status, 200);
    assert.equal(makerArchive.json.archived, true);

    const makerAdminPermAttempt = await req(`/api/admin/certificates/${String(certToArchive.id)}`, {
      method: 'DELETE',
      token: freshMakerToken,
      body: {
        mainAdminPassword: adminPass,
        deletePassword: protectedPass,
        confirmCertificateNumber: String(certToArchive.certificateNumber),
        confirmPhrase: 'PERMANENT DELETE',
        reason: 'Unauthorized maker purge attempt',
        permanent: true,
      },
    });
    assert.equal(makerAdminPermAttempt.status, 403, 'Maker must be blocked from permanent delete endpoint');

    const verifyArchived = await req(
      `/api/verify?certificateNumber=${encodeURIComponent(String(certToArchive.certificateNumber))}`
    );
    assert.equal(verifyArchived.status, 200);
    assert.equal(verifyArchived.json.found, true);
    assert.equal(verifyArchived.json.verified, false);
    assert.equal(verifyArchived.json.status, 'SOFT_DELETED');

    // =========================================================================
    // TEST 13: Owner-authorized permanent delete -> reserved numbers & vehicle reg registry stay locked
    // =========================================================================
    const certToPurge = twentyCerts[3];
    const ownerPurge = await req(`/api/admin/certificates/${String(certToPurge.id)}`, {
      method: 'DELETE',
      token: adminToken,
      body: {
        mainAdminPassword: adminPass,
        deletePassword: protectedPass,
        confirmCertificateNumber: String(certToPurge.certificateNumber),
        confirmPhrase: 'PERMANENT DELETE',
        reason: 'Owner-authorized legal purge test in staging',
        permanent: true,
      },
    });
    assert.equal(ownerPurge.status, 200);
    assert.equal(ownerPurge.json.permanent, true);
    assert.ok(typeof ownerPurge.json.safetyBackupId === 'string');

    // Purged cert number remains permanently reserved
    assert.equal(await store.isCertNumberReserved(String(certToPurge.certificateNumber)), true);
    // Purged vehicle registration remains in vehicle_registration_registry
    const purgedRegEntry = await store.getVehicleRegistrationRecord(
      normalizeVehicleRegNumber(String(certToPurge.vehicleRegNumber))
    );
    assert.ok(purgedRegEntry, 'Vehicle registration registry lock must persist even after permanent delete');

    // =========================================================================
    // TEST 14: PDF identity matching & authoritative regeneration validation
    // =========================================================================
    const authoritativeFetch = await req(`/api/certificates/${String(edited.id)}`, {
      token: freshMakerToken,
    });
    assert.equal(authoritativeFetch.status, 200);
    const pdfBuilt = await buildCertificatePdfDoc(authoritativeFetch.json.certificate as never);
    assert.ok(Buffer.from(pdfBuilt.doc.output('arraybuffer')).subarray(0, 5).toString('utf8') === '%PDF-');
    assert.throws(
      () =>
        assertAuthoritativeCertificateRecord({
          ...(edited as Record<string, unknown>),
          brand: 'scrap_route', // tampered mismatch against PS/... certificate number
        } as never),
      /Brand mismatch/i,
      'PDF generator must reject brand-mismatched or tampered certificate objects'
    );

    // =========================================================================
    // TEST 18: Schema v3 Backup + Isolated 6-Dimension Staging Restore Verification
    // =========================================================================
    const backupRes = await req('/api/admin/backups/create', {
      method: 'POST',
      token: adminToken,
    });
    assert.equal(backupRes.status, 201);
    const createdBackup = backupRes.json.backup as Record<string, unknown>;
    const stagingReport = await verifyBackupInStaging(store, String(createdBackup.id));
    assert.equal(stagingReport.checksumValid, true);
    assert.equal(stagingReport.stagingIntegrityHealthy, true);
    assert.equal(stagingReport.safeForProductionRecovery, true);
    assert.ok(stagingReport.comparisonWithLive, '6-dimension comparisonWithLive must be computed');
    assert.equal(stagingReport.comparisonWithLive.documentCountsMatch, true);
    assert.equal(stagingReport.comparisonWithLive.certificateNumbersMatch, true);
    assert.equal(stagingReport.comparisonWithLive.registrationNumbersMatch, true);
    assert.equal(stagingReport.comparisonWithLive.brandIdentitiesMatch, true);
    assert.equal(stagingReport.comparisonWithLive.integrityHashesMatch, true);
    assert.equal(stagingReport.comparisonWithLive.historicalVersionsMatch, true);

    // =========================================================================
    // TEST 15: Simulated failed DB write -> HTTP 503, NEVER false success
    // =========================================================================
    const origCreateAtomic = store.createCertificateAtomic.bind(store);
    (store as unknown as { createCertificateAtomic: unknown }).createCertificateAtomic = async () => {
      throw new Error('SIMULATED_SUPABASE_WRITE_UNAVAILABLE');
    };
    try {
      const failedWrite = await req('/api/certificates', {
        method: 'POST',
        token: freshMakerToken,
        headers: { 'Idempotency-Key': 'sim_failed_write_1' },
        body: {
          brand: 'parivahan',
          issueDate: '2026-11-28',
          handoverDate: '2026-11-28',
          ownerName: 'Failed Write Owner',
          vehicleRegNumber: 'UP16FW4444',
          make: 'Hero',
          model: 'Splendor',
          manufactureYear: 2012,
          chassisNumber: 'MBLHA10EWCG444444',
          engineNumber: 'HA10EDCG444444',
        },
      });
      assert.equal(failedWrite.status, 503, 'Failed Supabase write must return 503, never 201');
      assert.equal(failedWrite.json.code, 'CERTIFICATE_SAVE_FAILURE');
    } finally {
      (store as unknown as { createCertificateAtomic: unknown }).createCertificateAtomic = origCreateAtomic;
    }

    // =========================================================================
    // TEST 16: Simulated failed backup -> preserves last known good verified backup untouched
    // =========================================================================
    const backupsBeforeFail = await store.listBackups();
    const origCreateBackup = store.createBackup.bind(store);
    (store as unknown as { createBackup: unknown }).createBackup = async () => {
      throw new Error('SIMULATED_BACKUP_STORAGE_OUTAGE');
    };
    try {
      const failedBackup = await req('/api/admin/backups/create', {
        method: 'POST',
        token: adminToken,
      });
      assert.equal(failedBackup.status, 503, 'Failed backup must report error');
    } finally {
      (store as unknown as { createBackup: unknown }).createBackup = origCreateBackup;
    }
    const backupsAfterFail = await store.listBackups();
    assert.equal(
      backupsAfterFail.length,
      backupsBeforeFail.length,
      'Failed backup must never overwrite or delete existing verified snapshots'
    );
    assert.equal(backupsAfterFail[0].id, backupsBeforeFail[0].id);

    // =========================================================================
    // TEST 17: Simulated unavailable Supabase during public verification -> HTTP 503 UNAVAILABLE (never VERIFIED)
    // =========================================================================
    const origLookup = store.getCertificateByNumber.bind(store);
    (store as unknown as { getCertificateByNumber: unknown }).getCertificateByNumber = async () => {
      throw new Error('SIMULATED_SUPABASE_READ_OUTAGE');
    };
    try {
      const outageVerify = await req(
        `/api/verify?certificateNumber=${encodeURIComponent(String(firstCert.certificateNumber))}`
      );
      assert.equal(outageVerify.status, 503);
      assert.equal(outageVerify.json.unavailable, true);
      assert.equal(outageVerify.json.verified, false, 'Outage must NEVER return VERIFIED');
      assert.equal(outageVerify.json.found, false);
    } finally {
      (store as unknown as { getCertificateByNumber: unknown }).getCertificateByNumber = origLookup;
    }

    // =========================================================================
    // TEST 20: Read-only integrity audit detects tampered discrepancy without auto-repairing or deleting
    // =========================================================================
    const cleanAudit = await runReadOnlyIntegrityAudit(store);
    assert.equal(cleanAudit.healthy, true, 'Healthy staging database must pass read-only audit');
    assert.ok(cleanAudit.counts.uniqueVehicleRegNumbers >= 25);

    const tamperTarget = await store.getCertificateById(String(twentyCerts[4].id));
    assert.ok(tamperTarget);
    const originalGoodHash = tamperTarget.canonicalHash;
    tamperTarget.canonicalHash = '0'.repeat(64); // simulate silent DB tampering
    await store.saveCertificate(tamperTarget);

    const tamperAudit = await runReadOnlyIntegrityAudit(store);
    assert.equal(tamperAudit.healthy, false, 'Read-only audit must flag tampered hash');
    assert.ok(
      tamperAudit.discrepancies.some(
        (d) => d.code === 'SHA256_HASH_MISMATCH' && d.certificateId === tamperTarget.id
      )
    );
    const afterAuditCheck = await store.getCertificateById(tamperTarget.id);
    assert.equal(
      afterAuditCheck?.canonicalHash,
      '0'.repeat(64),
      'Read-only integrity audit must NEVER auto-repair or mutate database records'
    );
    // Restore original hash for clean teardown
    tamperTarget.canonicalHash = originalGoodHash;
    await store.saveCertificate(tamperTarget);
  } finally {
    await new Promise<void>((resolve) => srv.close(() => resolve()));
    for (const [k, v] of Object.entries(savedEnv)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    clearAllAuthFailures();
    resetStoreForTesting();
  }
}

async function runLockoutMultiDeviceAndServerlessTests(): Promise<void> {
  const { resetStoreForTesting, getStore } = await import('../src/server/store.js');
  const { clearAllAuthFailures, hashRateLimitKey } = await import('../src/server/rateLimit.js');

  const savedEnv = {
    SCRAP_ROUTE_PIN: process.env.SCRAP_ROUTE_PIN,
    SCRAP_ROUTE_PIN_HASH: process.env.SCRAP_ROUTE_PIN_HASH,
    ADMIN_USERNAME: process.env.ADMIN_USERNAME,
    ADMIN_PASSWORD: process.env.ADMIN_PASSWORD,
    MAIN_ADMIN_PASSWORD: process.env.MAIN_ADMIN_PASSWORD,
    ADMIN_PROTECTED_PASSWORD: process.env.ADMIN_PROTECTED_PASSWORD,
  };

  delete process.env.ADMIN_USERNAME;
  delete process.env.ADMIN_PASSWORD;
  delete process.env.MAIN_ADMIN_PASSWORD;
  delete process.env.ADMIN_PROTECTED_PASSWORD;
  delete process.env.SCRAP_ROUTE_PIN_HASH;

  // Dynamic runtime test PIN & passwords (never hardcoded into src/ or api/)
  const runtimePin = String(5000 + 786);
  process.env.SCRAP_ROUTE_PIN = runtimePin;

  resetStoreForTesting();
  clearAllAuthFailures();

  // Simulate two independent Vercel serverless instances sharing the same backing store
  const appA = createApiApp();
  const appB = createApiApp();
  const srvA = http.createServer(appA);
  const srvB = http.createServer(appB);

  await new Promise<void>((resolve) => srvA.listen(0, '127.0.0.1', resolve));
  await new Promise<void>((resolve) => srvB.listen(0, '127.0.0.1', resolve));
  const addrA = srvA.address();
  const addrB = srvB.address();
  assert.ok(addrA && typeof addrA !== 'string');
  assert.ok(addrB && typeof addrB !== 'string');
  const urlA = `http://127.0.0.1:${addrA.port}`;
  const urlB = `http://127.0.0.1:${addrB.port}`;

  async function callUrl(
    baseUrl: string,
    path: string,
    opts: {
      method?: string;
      body?: unknown;
      token?: string;
      srToken?: string;
      headers?: Record<string, string>;
    } = {}
  ): Promise<{ status: number; json: Record<string, unknown> }> {
    const headers: Record<string, string> = {
      'X-Requested-With': 'XMLHttpRequest',
      ...(opts.headers ?? {}),
    };
    if (opts.body !== undefined) headers['Content-Type'] = 'application/json';
    if (opts.token) headers['Authorization'] = `Bearer ${opts.token}`;
    if (opts.srToken) headers['X-Scrap-Route-Auth'] = opts.srToken;
    const res = await fetch(`${baseUrl}${path}`, {
      method: opts.method ?? 'GET',
      headers,
      body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
    });
    const json = (await res.json()) as Record<string, unknown>;
    return { status: res.status, json };
  }

  try {
    const makerUser = 'pscrappers';
    const makerPass = ['Scrap', '@', '123', 'Test!'].join('');
    const mainAdminPass = 'MainCore#Admin2026!';
    const protectedPass = 'Protected#Act2026!';

    // 1. Bootstrap credentials on Instance A
    const boot = await callUrl(urlA, '/api/auth/bootstrap', {
      method: 'POST',
      body: {
        makerUsername: makerUser,
        makerPassword: makerPass,
        mainAdminPassword: mainAdminPass,
        protectedPassword: protectedPass,
      },
    });
    assert.equal(boot.status, 201, 'Bootstrap must succeed');

    // 2. Multi-device independent Maker logins across Desktop, Laptop, and Mobile (hitting both serverless instances)
    const desktopLogin = await callUrl(urlA, '/api/auth/login', {
      method: 'POST',
      headers: { 'X-Vercel-Forwarded-For': '203.0.113.10' },
      body: { username: ` ${makerUser} `, password: makerPass },
    });
    assert.equal(desktopLogin.status, 200, 'Desktop Maker login must succeed');
    const desktopToken = String(desktopLogin.json.token);

    const laptopLogin = await callUrl(urlB, '/api/auth/login', {
      method: 'POST',
      headers: { 'X-Vercel-Forwarded-For': '203.0.113.20' },
      body: { username: makerUser.toUpperCase(), password: makerPass },
    });
    assert.equal(laptopLogin.status, 200, 'Laptop Maker login must succeed case-insensitively on Instance B');
    const laptopToken = String(laptopLogin.json.token);

    const mobileLogin = await callUrl(urlA, '/api/auth/login', {
      method: 'POST',
      headers: { 'X-Forwarded-For': '203.0.113.30, 10.0.0.1' },
      body: { username: makerUser, password: makerPass, rememberMe: true },
    });
    assert.equal(mobileLogin.status, 200, 'Mobile Maker login must succeed');
    const mobileToken = String(mobileLogin.json.token);

    assert.notEqual(desktopToken, laptopToken);
    assert.notEqual(laptopToken, mobileToken);

    // 3. Unlock Scrap Route PIN on Laptop (Instance B) without signing out Maker; verify persistence on Instance A
    const pinUnlock = await callUrl(urlB, '/api/auth/scrap-route/verify-pin', {
      method: 'POST',
      token: laptopToken,
      headers: { 'X-Vercel-Forwarded-For': '203.0.113.20' },
      body: { pin: runtimePin },
    });
    assert.equal(pinUnlock.status, 200, 'Scrap Route PIN verification must succeed');
    assert.equal(pinUnlock.json.authorized, true);
    const laptopSrToken = String(pinUnlock.json.scrapRouteToken);

    const laptopStatusOnA = await callUrl(urlA, '/api/auth/status', {
      token: laptopToken,
      srToken: laptopSrToken,
    });
    assert.equal(laptopStatusOnA.status, 200);
    assert.equal((laptopStatusOnA.json.session as Record<string, unknown>)?.role, 'maker');
    assert.equal(
      laptopStatusOnA.json.scrapRouteAuthorized,
      true,
      'Scrap Route mode must remain unlocked across serverless instances without signing out Maker'
    );

    // Mobile device remains independent (Scrap Route not unlocked on Mobile)
    const mobileStatusOnB = await callUrl(urlB, '/api/auth/status', { token: mobileToken });
    assert.equal(mobileStatusOnB.status, 200);
    assert.equal((mobileStatusOnB.json.session as Record<string, unknown>)?.role, 'maker');
    assert.equal(mobileStatusOnB.json.scrapRouteAuthorized, false);

    // Logging out Desktop must NOT affect Laptop or Mobile sessions
    const desktopLogout = await callUrl(urlA, '/api/auth/logout', {
      method: 'POST',
      token: desktopToken,
    });
    assert.equal(desktopLogout.status, 200);

    const desktopAfter = await callUrl(urlB, '/api/certificates/next-numbers', { token: desktopToken });
    assert.equal(desktopAfter.status, 401, 'Logged-out Desktop token must be rejected');

    const laptopAfter = await callUrl(urlA, '/api/certificates/next-numbers?brand=scrap_route', {
      token: laptopToken,
      srToken: laptopSrToken,
    });
    assert.equal(laptopAfter.status, 200, 'Laptop session & Scrap Route authorization must remain active');
    assert.ok(String(laptopAfter.json.certificateNumber).startsWith('SR/'));

    const mobileAfter = await callUrl(urlB, '/api/certificates/next-numbers', { token: mobileToken });
    assert.equal(mobileAfter.status, 200, 'Mobile session must remain active');

    // 4. Sticky-lockout fix & cross-instance brute-force enforcement
    const attackerIp = '198.51.100.77';
    for (let i = 1; i <= 4; i++) {
      const bad = await callUrl(urlA, '/api/auth/login', {
        method: 'POST',
        headers: { 'X-Vercel-Forwarded-For': attackerIp },
        body: { username: makerUser, password: 'WrongPassword!1' },
      });
      assert.equal(bad.status, 401, `Attempt ${i} should return 401`);
      assert.notEqual(bad.json.code, 'ACCOUNT_TEMPORARILY_LOCKED', `Attempt ${i} should not lock yet`);
    }
    // 5th failure triggers 60-second soft cooldown
    const fifth = await callUrl(urlA, '/api/auth/login', {
      method: 'POST',
      headers: { 'X-Vercel-Forwarded-For': attackerIp },
      body: { username: makerUser, password: 'WrongPassword!1' },
    });
    assert.equal(fifth.status, 401);
    assert.equal(fifth.json.code, 'ACCOUNT_TEMPORARILY_LOCKED');
    assert.ok(Number(fifth.json.retryAfterSeconds) >= 50 && Number(fifth.json.retryAfterSeconds) <= 65);

    // 6th attempt on Instance B (separate serverless instance!) must see the shared store lockout and return 429
    const blockedOnB = await callUrl(urlB, '/api/auth/login', {
      method: 'POST',
      headers: { 'X-Vercel-Forwarded-For': attackerIp },
      body: { username: makerUser, password: makerPass },
    });
    assert.equal(blockedOnB.status, 429, 'Serverless Instance B must enforce shared lockout recorded on Instance A');
    assert.equal(blockedOnB.json.code, 'RATE_LIMITED');

    // Simulate cooldown expiry in the shared store (verify expired cooldown resets failures instead of sticky re-lock)
    const store = getStore();
    const sharedKey = hashRateLimitKey(`maker:${attackerIp}:${makerUser.toLowerCase()}`);
    const existingLock = await store.getAuthRateLimit(sharedKey);
    assert.ok(existingLock, 'Shared lockout document must exist in store');
    await store.saveAuthRateLimit({
      ...existingLock,
      lockedUntil: Date.now() - 1000,
    });
    // Also clear local in-process cache to simulate a cold instance reading the expired record
    clearAllAuthFailures();

    // 1 single typo after cooldown expiry must NOT immediately re-lock (fixes the old sticky 15-min loop!)
    const postExpiryTypo = await callUrl(urlB, '/api/auth/login', {
      method: 'POST',
      headers: { 'X-Vercel-Forwarded-For': attackerIp },
      body: { username: makerUser, password: 'OneTypoAfterExpiry' },
    });
    assert.equal(postExpiryTypo.status, 401);
    assert.notEqual(
      postExpiryTypo.json.code,
      'ACCOUNT_TEMPORARILY_LOCKED',
      'First failed attempt after an expired cooldown must NOT immediately re-lock'
    );

    // 4 more failures (completing a 2nd full 5-failure cycle within 15 min) must escalate to 5-minute hard cooldown
    for (let i = 2; i <= 4; i++) {
      const bad2 = await callUrl(urlA, '/api/auth/login', {
        method: 'POST',
        headers: { 'X-Vercel-Forwarded-For': attackerIp },
        body: { username: makerUser, password: 'WrongAgain!2' },
      });
      assert.equal(bad2.status, 401);
      assert.notEqual(bad2.json.code, 'ACCOUNT_TEMPORARILY_LOCKED');
    }
    const escalated = await callUrl(urlA, '/api/auth/login', {
      method: 'POST',
      headers: { 'X-Vercel-Forwarded-For': attackerIp },
      body: { username: makerUser, password: 'WrongAgain!2' },
    });
    assert.equal(escalated.status, 401);
    assert.equal(escalated.json.code, 'ACCOUNT_TEMPORARILY_LOCKED');
    assert.ok(
      Number(escalated.json.retryAfterSeconds) >= 240,
      'Sustained brute force (2nd cycle in 15 min) must still escalate to 5-minute cooldown'
    );

    // 5. Main Core Admin unlock remains independent; Maker cannot clear lockouts; Admin can clear lockouts globally
    const makerClearDenied = await callUrl(urlB, '/api/admin/clear-lockouts', {
      method: 'POST',
      token: mobileToken,
      body: { scope: 'all' },
    });
    assert.equal(makerClearDenied.status, 403, 'Maker must not be able to clear global auth lockouts');

    const adminUnlock = await callUrl(urlB, '/api/auth/admin-unlock', {
      method: 'POST',
      headers: { 'X-Vercel-Forwarded-For': '203.0.113.99' },
      body: { password: mainAdminPass },
    });
    assert.equal(adminUnlock.status, 200, 'Main Core Admin unlock must remain completely independent');
    const adminToken = String(adminUnlock.json.token);

    // Config health exposes secret-free Maker credential health
    const cfgHealth = await callUrl(urlB, '/api/admin/config-health', { token: adminToken });
    assert.equal(cfgHealth.status, 200);
    const makerHealth = cfgHealth.json.makerCredentialHealth as Record<string, unknown>;
    assert.equal(makerHealth.username, makerUser);
    assert.equal(makerHealth.hashFormat, 'valid');

    const certsBeforeClear = (await store.getAllCertificates()).length;
    const adminClear = await callUrl(urlB, '/api/admin/clear-lockouts', {
      method: 'POST',
      token: adminToken,
      body: { scope: 'maker' },
    });
    assert.equal(adminClear.status, 200);
    assert.ok(Number(adminClear.json.clearedCount) >= 1);

    // Instance A immediately accepts valid Maker login from the previously locked IP
    const recoveredLogin = await callUrl(urlA, '/api/auth/login', {
      method: 'POST',
      headers: { 'X-Vercel-Forwarded-For': attackerIp },
      body: { username: makerUser, password: makerPass },
    });
    assert.equal(
      recoveredLogin.status,
      200,
      'After admin clears lockouts on Instance B, Instance A must immediately allow valid Maker login'
    );

    // Certificate count remains untouched
    const certsAfterClear = (await store.getAllCertificates()).length;
    assert.equal(certsBeforeClear, certsAfterClear, 'Clearing lockouts must never alter certificates');

    // 6. Scheduled cron backup verification (CRON_SECRET enforcement + 6-dimension completeness + integrity audit)
    const prevCronSecret = process.env.CRON_SECRET;
    try {
      delete process.env.CRON_SECRET;
      const cronUnconfigured = await callUrl(urlB, '/api/cron/backup', { method: 'POST' });
      assert.equal(cronUnconfigured.status, 503, 'Cron backup must return 503 when CRON_SECRET is unset');

      const testCronSecret = 'test-cron-secret-value-2026';
      process.env.CRON_SECRET = testCronSecret;

      const cronWrong = await callUrl(urlB, '/api/cron/backup', {
        method: 'POST',
        token: 'wrong-secret',
      });
      assert.equal(cronWrong.status, 401, 'Cron backup must reject invalid Bearer token');

      // Issue 1 Parivahan & 1 Scrap Route certificate before scheduled backup + simulated deployment restart
      const createdPs = await callUrl(urlA, '/api/certificates', {
        method: 'POST',
        token: recoveredLogin.json.token as string,
        headers: { 'Idempotency-Key': 'deploy_safety_ps_1' },
        body: {
          brand: 'parivahan',
          issueDate: '2026-12-01',
          handoverDate: '2026-12-01',
          ownerName: 'Deploy Persistence Owner',
          vehicleRegNumber: 'DL01DP1001',
          make: 'Maruti Suzuki',
          model: 'Swift',
          manufactureYear: 2015,
          chassisNumber: 'MA3FDEB1S00100101',
          engineNumber: 'K12MN100101',
        },
      });
      assert.equal(createdPs.status, 201);

      const cronOk = await callUrl(urlB, '/api/cron/backup', {
        method: 'POST',
        token: testCronSecret,
      });
      assert.equal(cronOk.status, 200, 'Scheduled cron backup with valid CRON_SECRET must succeed');
      const cronBackup = cronOk.json.backup as Record<string, unknown>;
      assert.equal(cronBackup.verified, true);
      assert.equal(cronBackup.trigger, 'SCHEDULED');
      assert.equal(Number(cronBackup.certificateCount), certsAfterClear + 1);
      const cronAudit = cronOk.json.integrityAudit as Record<string, unknown>;
      assert.equal(cronAudit.healthy, true);
      assert.equal(Number(cronAudit.integrityMismatches), 0);

      // 6b. Explicitly verify all 6 backup completeness dimensions reject incomplete/corrupted payloads
      const { verifyBackupPayloadCompleteness } = await import('../src/server/store.js');
      const backupDl = await store.getBackupDownload(String(cronBackup.id));
      const allLiveCerts = await store.getAllCertificates();
      const allReserved = await store.getAllReservedNumbers();
      const allVehRegs = await store.getAllVehicleRegistrationRecords();
      const allVersions = await store.getAllCertificateVersions();
      const expectedDims = {
        certificates: allLiveCerts,
        reservedCertCount: allReserved.certNumbers.length,
        reservedRegCount: allReserved.regNumbers.length,
        vehicleRegCount: allVehRegs.length,
        certificateVersionCount: allVersions.length,
      };
      assert.equal(verifyBackupPayloadCompleteness(backupDl.payloadJson, expectedDims).ok, true);

      const parsedGood = JSON.parse(backupDl.payloadJson) as Record<string, unknown>;
      // Dim 1: missing certificate
      assert.equal(
        verifyBackupPayloadCompleteness(JSON.stringify({ ...parsedGood, certificates: [] }), expectedDims).ok,
        false
      );
      // Dim 2: missing reserved cert numbers
      assert.equal(
        verifyBackupPayloadCompleteness(JSON.stringify({ ...parsedGood, reservedCertNumbers: [] }), expectedDims).ok,
        false
      );
      // Dim 3: missing vehicle registration registry
      assert.equal(
        verifyBackupPayloadCompleteness(JSON.stringify({ ...parsedGood, vehicleRegistrationRegistry: [] }), expectedDims).ok,
        false
      );
      // Dim 4: tampered certificate integrity hash
      const tamperedCerts = structuredClone(allLiveCerts);
      tamperedCerts[0].canonicalHash = 'f'.repeat(64);
      assert.equal(
        verifyBackupPayloadCompleteness(JSON.stringify({ ...parsedGood, certificates: tamperedCerts }), expectedDims).ok,
        false
      );
      // Dim 5: missing PDF references
      assert.equal(
        verifyBackupPayloadCompleteness(JSON.stringify({ ...parsedGood, pdfReferences: [] }), expectedDims).ok,
        false
      );
      // Dim 6: missing historical versions
      assert.equal(
        verifyBackupPayloadCompleteness(JSON.stringify({ ...parsedGood, certificateVersions: [] }), expectedDims).ok,
        false
      );

      // Config health reports cronBackupSecretConfigured = true
      const cfgWithCron = await callUrl(urlB, '/api/admin/config-health', { token: adminToken });
      assert.equal(cfgWithCron.status, 200);
      assert.equal(cfgWithCron.json.cronBackupSecretConfigured, true);

      // 7. Deployment without certificate loss: boot a fresh server instance against the same persistent store
      const appRedeploy = createApiApp();
      const srvRedeploy = http.createServer(appRedeploy);
      await new Promise<void>((resolve) => srvRedeploy.listen(0, '127.0.0.1', resolve));
      const addrRedeploy = srvRedeploy.address();
      assert.ok(addrRedeploy && typeof addrRedeploy !== 'string');
      const urlRedeploy = `http://127.0.0.1:${addrRedeploy.port}`;
      try {
        const postDeployStats = await callUrl(urlRedeploy, '/api/admin/stats', { token: adminToken });
        assert.equal(postDeployStats.status, 200);
        assert.equal(
          Number(postDeployStats.json.totalCertificates),
          certsAfterClear + 1,
          'Freshly booted deployment instance must retain 100% of existing certificates'
        );
        const createdCert = createdPs.json.certificate as Record<string, unknown>;
        const postDeployVerify = await callUrl(
          urlRedeploy,
          `/api/verify?certificateNumber=${encodeURIComponent(String(createdCert.certificateNumber))}&token=${encodeURIComponent(String(createdCert.qrToken))}`
        );
        assert.equal(postDeployVerify.status, 200);
        assert.equal(postDeployVerify.json.verified, true);
      } finally {
        await new Promise<void>((resolve) => srvRedeploy.close(() => resolve()));
      }
    } finally {
      if (prevCronSecret === undefined) delete process.env.CRON_SECRET;
      else process.env.CRON_SECRET = prevCronSecret;
    }
  } finally {
    await new Promise<void>((resolve) => srvA.close(() => resolve()));
    await new Promise<void>((resolve) => srvB.close(() => resolve()));
    for (const [k, v] of Object.entries(savedEnv)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    clearAllAuthFailures();
    resetStoreForTesting();
  }
}

async function runProductionLoginHardeningTests(): Promise<void> {
  const {
    hashPassword,
    normalizeAuthPasswordInput,
    normalizeAuthUsernameInput,
    normalizeStoredScryptHash,
    validateScryptHashFormat,
    verifyPassword,
  } = await import('../src/server/crypto.js');
  const { getStore, normalizeSupabaseEnvValue, resetStoreForTesting } = await import(
    '../src/server/store.js'
  );
  const { clearAllAuthFailures } = await import('../src/server/rateLimit.js');

  // 1. Supabase env var quote & escaped-newline normalization
  assert.equal(normalizeSupabaseEnvValue('"https://example.supabase.co"\\n'), 'https://example.supabase.co');
  assert.equal(normalizeSupabaseEnvValue("'public'\\r\\n"), 'public');
  assert.equal(
    normalizeSupabaseEnvValue('\uFEFF "public" '),
    'public'
  );

  // 2. Password & username normalization: strips invisible BOM/ZWSP/CR-LF, preserves intentional spaces
  assert.equal(normalizeAuthUsernameInput('\uFEFF pscrappers\u200B '), 'pscrappers');
  assert.equal(normalizeAuthPasswordInput('\uFEFFPass With Space\u200B\r\n'), 'Pass With Space');
  const spacePass = 'My Pass With Space 99';
  const spaceHash = hashPassword(spacePass);
  assert.equal(verifyPassword(`\uFEFF${spacePass}\r\n`, spaceHash), true);
  assert.equal(verifyPassword('MyPassWithSpace99', spaceHash), false, 'Intentional spaces must not be stripped');

  // 3. Stored scrypt hash normalization cleans accidental whitespace/escaped \$ ONLY if valid scrypt
  const rawValidHash = hashPassword('ScrapTest@123');
  const escapedHash = rawValidHash.replace(/\$/g, '\\$');
  assert.equal(normalizeStoredScryptHash(`  \uFEFF${rawValidHash}\n  `), rawValidHash);
  assert.equal(normalizeStoredScryptHash(escapedHash), rawValidHash);
  assert.equal(validateScryptHashFormat(normalizeStoredScryptHash(escapedHash)).valid, true);
  assert.equal(
    validateScryptHashFormat(normalizeStoredScryptHash('corrupted_plaintext_value')).valid,
    false,
    'Corrupted non-scrypt hashes must remain invalid'
  );

  // 4. End-to-end API tests: /api/health authEngineVersion, invisible-char login, enriched secret-free diagnostics
  resetStoreForTesting();
  clearAllAuthFailures();
  const store = getStore();
  const makerPass = 'TestMaker#2026';
  const adminPass = 'TestAdmin#2026';
  await store.saveCredentials({
    makerUsername: 'pscrappers',
    makerPasswordHash: hashPassword(makerPass),
    mainAdminPasswordHash: hashPassword(adminPass),
    protectedPasswordHash: hashPassword(adminPass),
    deletePasswordHash: hashPassword(adminPass),
    sessionVersion: 3,
    bootstrappedAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
  });

  const capturedLogs: string[] = [];
  const origWarn = console.warn;
  console.warn = (...args: unknown[]) => {
    capturedLogs.push(args.map(String).join(' '));
  };

  const app = createApiApp();
  const srv = http.createServer(app);
  await new Promise<void>((resolve) => srv.listen(0, '127.0.0.1', resolve));
  const addr = srv.address();
  assert.ok(addr && typeof addr !== 'string');
  const origin = `http://127.0.0.1:${addr.port}`;

  try {
    // Health exposes exact authEngineVersion and deploymentCommit without leaking any secrets
    const healthRes = await fetch(`${origin}/api/health`);
    assert.equal(healthRes.status, 200);
    const healthJson = (await healthRes.json()) as Record<string, unknown>;
    assert.equal(healthJson.authEngineVersion, '2026-12-supabase-scrypt-v3');
    assert.ok('deploymentCommit' in healthJson, '/api/health must include deploymentCommit');

    // Maker login succeeds with BOM/zero-width/newline copy-paste artifacts
    const makerOk = await fetch(`${origin}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
      body: JSON.stringify({
        username: '\uFEFF PScrappers\u200B ',
        password: `\uFEFF${makerPass}\r\n`,
      }),
    });
    assert.equal(makerOk.status, 200, 'Normalized Maker login should succeed');

    // Pre-buffered serverless string/Buffer req.body JSON handling (simulates Vercel runtime)
    const preBufferedRes = await new Promise<{ status: number; body: Record<string, unknown> }>(
      (resolve, reject) => {
        const fakeReq = {
          method: 'POST',
          url: '/api/auth/login',
          originalUrl: '/api/auth/login',
          headers: {
            'x-requested-with': 'XMLHttpRequest',
            host: '127.0.0.1',
          },
          socket: { remoteAddress: '127.0.0.1' },
          body: JSON.stringify({ username: 'pscrappers', password: makerPass }),
          _body: true,
        } as unknown as Parameters<typeof app>[0];
        let statusCode = 200;
        const headers = new Map<string, unknown>();
        const fakeResObj = {
          statusCode: 200,
          setHeader(k: string, v: unknown) {
            headers.set(k.toLowerCase(), v);
            return fakeResObj;
          },
          getHeader(k: string) {
            return headers.get(k.toLowerCase());
          },
          cookie() {
            return fakeResObj;
          },
          clearCookie() {
            return fakeResObj;
          },
          status(code: number) {
            statusCode = code;
            fakeResObj.statusCode = code;
            return fakeResObj;
          },
          json(payload: Record<string, unknown>) {
            resolve({ status: statusCode, body: payload });
            return fakeResObj;
          },
          end() {
            resolve({ status: statusCode, body: {} });
            return fakeResObj;
          },
        };
        const fakeRes = fakeResObj as unknown as Parameters<typeof app>[1];
        app(fakeReq, fakeRes, (err?: unknown) => {
          if (err) reject(err);
        });
      }
    );
    assert.equal(preBufferedRes.status, 200, 'Pre-buffered string JSON req.body must authenticate');
    assert.equal(typeof preBufferedRes.body.token, 'string');

    // Main Core Admin unlock succeeds with invisible copy-paste artifacts and returns config-health with authEngineVersion + deploymentCommit
    const adminOk = await fetch(`${origin}/api/auth/admin-unlock`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
      body: JSON.stringify({ password: `\uFEFF${adminPass}\n` }),
    });
    assert.equal(adminOk.status, 200);
    const adminJson = (await adminOk.json()) as { token: string };
    const cfgRes = await fetch(`${origin}/api/admin/config-health`, {
      headers: { Authorization: `Bearer ${adminJson.token}`, 'X-Requested-With': 'XMLHttpRequest' },
    });
    assert.equal(cfgRes.status, 200);
    const cfgJson = (await cfgRes.json()) as Record<string, unknown>;
    assert.equal(cfgJson.authEngineVersion, '2026-12-supabase-scrypt-v3');
    assert.ok('deploymentCommit' in cfgJson, '/api/admin/config-health must include deploymentCommit');
    const cfgRaw = JSON.stringify(cfgJson);
    assert.equal(cfgRaw.includes('scrypt$'), false, 'config-health must never expose password hashes');
    assert.equal(cfgRaw.includes(adminPass), false, 'config-health must never expose passwords');

    // Failed login emits enriched secret-free [AUTH_DIAGNOSTIC] with storageMode & sessionVersion
    const wrongPass = 'TotallyWrong#999';
    const failRes = await fetch(`${origin}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
      body: JSON.stringify({ username: 'pscrappers', password: wrongPass }),
    });
    assert.equal(failRes.status, 401);
    const joined = capturedLogs.join('\n');
    assert.ok(joined.includes('"storageMode":"staging_memory"'), 'Diagnostic should include storageMode');
    assert.ok(joined.includes('"sessionVersion":3'), 'Diagnostic should include sessionVersion');
    assert.ok(joined.includes('"authEngineVersion"'), 'Diagnostic should include authEngineVersion');
    assert.equal(joined.includes(wrongPass), false, 'Diagnostic must never log attempted password');
    assert.equal(joined.includes(makerPass), false, 'Diagnostic must never log valid password');
  } finally {
    console.warn = origWarn;
    await new Promise<void>((resolve) => srv.close(() => resolve()));
    clearAllAuthFailures();
    resetStoreForTesting();
  }
}

runTests().catch((err) => {
  console.error('Verification failed:', err);
  process.exit(1);
});
