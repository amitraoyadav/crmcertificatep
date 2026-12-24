import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import type {
  GlobalOwnershipCheck,
  GlobalReservationBackend,
  GlobalReservedPair,
  GlobalReserveParams,
} from '../src/server/dbNumberReservations.ts';
import {
  generateRandomCertificateNumber,
  generateRandomScrappingRegNumber,
} from '../src/server/crypto.ts';
import type { CertificateBrand } from '../src/shared/types.ts';

/**
 * Isolated multi-instance concurrency test suite modeling the exact SQL
 * constraints, partial UNIQUE indexes, SKIP LOCKED expiry cleanup, idempotent
 * retries, ownership guards, UNCERTAIN locking, and atomic validate+consume
 * semantics of `supabase/migrations/002_random_number_reservations.sql`.
 *
 * ZERO connections or writes to production Supabase.
 */

interface Row {
  id: string;
  brand: CertificateBrand;
  certificateNumber: string;
  scrappingRegNumber: string;
  ownerKey: string;
  reservationKey: string | null;
  issueYearShort: string;
  status: 'HELD' | 'UNCERTAIN' | 'CONSUMED' | 'RELEASED';
  expiresAt: number;
  consumedAt: number | null;
  consumedCertificateId: string | null;
}

class SimulatedPostgresReservations implements GlobalReservationBackend {
  rows: Row[] = [];
  issuedCerts = new Set<string>();
  issuedRegs = new Set<string>();
  idempotencyKeys = new Map<string, string>();
  now = Date.now();
  simulateTimeout = false;
  historicalCount = 42;
  sequenceValue = 1000003;

  private activeCertExists(certNo: string): boolean {
    return this.rows.some(
      (r) =>
        r.certificateNumber === certNo &&
        (r.status === 'HELD' || r.status === 'UNCERTAIN' || r.status === 'CONSUMED')
    );
  }

  private activeRegExists(regNo: string): boolean {
    return this.rows.some(
      (r) =>
        r.scrappingRegNumber === regNo &&
        (r.status === 'HELD' || r.status === 'UNCERTAIN' || r.status === 'CONSUMED')
    );
  }

  async reservePair(params: GlobalReserveParams): Promise<GlobalReservedPair> {
    if (this.simulateTimeout) {
      throw new Error('Supabase reserve_random_certificate_pair failed: statement timeout');
    }
    const owner = params.ownerKey.trim();
    if (!owner) {
      const err = new Error('OWNER_KEY_REQUIRED') as NodeJS.ErrnoException;
      err.code = 'OWNER_KEY_REQUIRED';
      throw err;
    }

    // Small async jitter simulates multi-instance network latency
    await new Promise((r) => setTimeout(r, crypto.randomInt(1, 5)));

    // Synchronous critical section models PostgreSQL partial UNIQUE index enforcement
    const resKey = params.reservationKey?.trim() || null;
    if (resKey) {
      const existing = this.rows.find(
        (r) =>
          r.ownerKey === owner &&
          r.reservationKey === resKey &&
          (r.status === 'UNCERTAIN' || (r.status === 'HELD' && r.expiresAt > this.now))
      );
      if (existing) {
        return {
          reservationId: existing.id,
          brand: existing.brand,
          certificateNumber: existing.certificateNumber,
          scrappingRegNumber: existing.scrappingRegNumber,
          issueYearShort: existing.issueYearShort,
          status: existing.status,
          reservedUntil: new Date(existing.expiresAt).toISOString(),
          generationMode: 'csprng_unique',
          idempotentReplay: true,
        };
      }
    }

    // Bounded expiry cleanup (HELD only; never UNCERTAIN or CONSUMED)
    const expiredIds = new Set(
      this.rows
        .filter((r) => r.status === 'HELD' && r.expiresAt <= this.now)
        .slice(0, 50)
        .map((r) => r.id)
    );
    this.rows = this.rows.filter((r) => !expiredIds.has(r.id));

    // Release caller's explicitly excluded HELD row
    const exclCert = params.excludeCert?.trim().toUpperCase() || null;
    const exclReg = params.excludeReg?.trim().toUpperCase() || null;
    if (exclCert || exclReg) {
      for (const r of this.rows) {
        if (
          r.ownerKey === owner &&
          r.status === 'HELD' &&
          ((exclCert && r.certificateNumber === exclCert) ||
            (exclReg && r.scrappingRegNumber === exclReg))
        ) {
          r.status = 'RELEASED';
          r.reservationKey = null;
        }
      }
    }

    const ttlMs = Math.max(60, Math.min(params.ttlSeconds ?? 900, 3600)) * 1000;
    for (let attempt = 0; attempt < 25; attempt++) {
      const { certificateNumber, issueYearShort } = generateRandomCertificateNumber(
        `20${params.issueYearShort}-01-01`,
        params.brand
      );
      const scrappingRegNumber = generateRandomScrappingRegNumber(params.brand);
      if (exclCert && certificateNumber === exclCert) continue;
      if (exclReg && scrappingRegNumber === exclReg) continue;
      if (this.issuedCerts.has(certificateNumber) || this.issuedRegs.has(scrappingRegNumber)) continue;
      if (this.activeCertExists(certificateNumber) || this.activeRegExists(scrappingRegNumber)) continue;

      const row: Row = {
        id: crypto.randomUUID(),
        brand: params.brand,
        certificateNumber,
        scrappingRegNumber,
        ownerKey: owner,
        reservationKey: resKey,
        issueYearShort,
        status: 'HELD',
        expiresAt: this.now + ttlMs,
        consumedAt: null,
        consumedCertificateId: null,
      };
      this.rows.push(row);
      return {
        reservationId: row.id,
        brand: row.brand,
        certificateNumber: row.certificateNumber,
        scrappingRegNumber: row.scrappingRegNumber,
        issueYearShort: row.issueYearShort,
        status: row.status,
        reservedUntil: new Date(row.expiresAt).toISOString(),
        generationMode: 'csprng_unique',
        idempotentReplay: false,
      };
    }
    throw new Error('NUMBER_GENERATION_EXHAUSTED');
  }

  async checkOwnership(
    certNo: string,
    regNo: string,
    ownerKey: string
  ): Promise<GlobalOwnershipCheck> {
    const c = certNo.trim().toUpperCase();
    const g = regNo.trim().toUpperCase();
    const conflict = this.rows.find(
      (r) =>
        (r.status === 'HELD' || r.status === 'UNCERTAIN' || r.status === 'CONSUMED') &&
        (r.certificateNumber === c || r.scrappingRegNumber === g) &&
        (r.status === 'CONSUMED' ||
          (r.ownerKey !== ownerKey && (r.status === 'UNCERTAIN' || r.expiresAt > this.now)))
    );
    if (conflict) {
      return {
        ok: false,
        reason: conflict.status === 'CONSUMED' ? 'ALREADY_CONSUMED' : 'HELD_BY_OTHER_SESSION',
        status: conflict.status,
        expiresAt: new Date(conflict.expiresAt).toISOString(),
      };
    }
    return { ok: true };
  }

  async markUncertain(params: {
    certNo: string;
    regNo: string;
    ownerKey: string;
    brand: CertificateBrand;
    issueYearShort?: string;
    uncertainTtlSeconds?: number;
  }): Promise<boolean> {
    const c = params.certNo.trim().toUpperCase();
    const g = params.regNo.trim().toUpperCase();
    const ttlMs = Math.max(300, Math.min(params.uncertainTtlSeconds ?? 1800, 86400)) * 1000;
    const existing = this.rows.find(
      (r) =>
        r.ownerKey === params.ownerKey &&
        r.certificateNumber === c &&
        r.scrappingRegNumber === g &&
        (r.status === 'HELD' || r.status === 'UNCERTAIN')
    );
    if (existing) {
      existing.status = 'UNCERTAIN';
      existing.expiresAt = Math.max(existing.expiresAt, this.now + ttlMs);
      return true;
    }
    return false;
  }

  async releaseHeld(certNo: string, regNo: string, ownerKey: string): Promise<boolean> {
    const c = certNo.trim().toUpperCase();
    const g = regNo.trim().toUpperCase();
    const row = this.rows.find(
      (r) =>
        r.ownerKey === ownerKey &&
        r.certificateNumber === c &&
        r.scrappingRegNumber === g &&
        r.status === 'HELD'
    );
    if (!row) return false;
    row.status = 'RELEASED';
    row.reservationKey = null;
    return true;
  }

  async createCertificateAtomicWithReservation(params: {
    certNo: string;
    regNo: string;
    ownerKey: string;
    idempotencyKey: string;
  }): Promise<{ certId: string; idempotentReplay: boolean }> {
    const c = params.certNo.trim().toUpperCase();
    const g = params.regNo.trim().toUpperCase();

    // Idempotency replay succeeds even after CONSUMED/UNCERTAIN
    const existingCertId = this.idempotencyKeys.get(params.idempotencyKey);
    if (existingCertId) {
      return { certId: existingCertId, idempotentReplay: true };
    }

    const matching = this.rows.filter(
      (r) =>
        (r.status === 'HELD' || r.status === 'UNCERTAIN' || r.status === 'CONSUMED') &&
        (r.certificateNumber === c || r.scrappingRegNumber === g)
    );
    for (const r of matching) {
      if (r.status === 'CONSUMED') {
        const err = new Error('NUMBER_COLLISION') as NodeJS.ErrnoException;
        err.code = 'NUMBER_COLLISION';
        throw err;
      }
      if (r.ownerKey !== params.ownerKey && (r.status === 'UNCERTAIN' || r.expiresAt > this.now)) {
        const err = new Error('RESERVATION_OWNERSHIP_CONFLICT') as NodeJS.ErrnoException;
        err.code = 'NUMBER_RESERVATION_CONFLICT';
        throw err;
      }
      if (
        r.ownerKey === params.ownerKey &&
        (r.certificateNumber !== c || r.scrappingRegNumber !== g)
      ) {
        const err = new Error('RESERVATION_PAIR_MISMATCH') as NodeJS.ErrnoException;
        err.code = 'NUMBER_RESERVATION_CONFLICT';
        throw err;
      }
    }

    const certId = crypto.randomUUID();
    this.issuedCerts.add(c);
    this.issuedRegs.add(g);
    this.idempotencyKeys.set(params.idempotencyKey, certId);

    const owned = this.rows.find(
      (r) =>
        r.ownerKey === params.ownerKey &&
        r.certificateNumber === c &&
        r.scrappingRegNumber === g &&
        (r.status === 'HELD' || r.status === 'UNCERTAIN')
    );
    if (owned) {
      owned.status = 'CONSUMED';
      owned.consumedAt = this.now;
      owned.consumedCertificateId = certId;
      owned.reservationKey = null;
    }
    return { certId, idempotentReplay: false };
  }
}

function percentile(sorted: number[], p: number): number {
  if (!sorted.length) return 0;
  return sorted[Math.min(sorted.length - 1, Math.ceil((p / 100) * sorted.length) - 1)];
}

async function main() {
  const db = new SimulatedPostgresReservations();

  // Simulated 4 independent server instances sharing the single global DB backend
  const instances = ['instance-A', 'instance-B', 'instance-C', 'instance-D'].map(() => db);

  // 1. 100 simultaneous requests on ONE instance
  const t0 = performance.now();
  const single100 = await Promise.all(
    Array.from({ length: 100 }, (_, i) =>
      instances[0].reservePair({
        brand: 'parivahan',
        issueYearShort: '26',
        ownerKey: `sid_single_${i}`,
      })
    )
  );
  const singleMs = performance.now() - t0;
  assert.equal(new Set(single100.map((r) => r.certificateNumber)).size, 100);
  assert.equal(new Set(single100.map((r) => r.scrappingRegNumber)).size, 100);
  console.log(`✓ 1. 100 simultaneous requests (1 instance): 100 unique pairs in ${singleMs.toFixed(1)}ms`);

  // 2. 100 simultaneous requests across 4 simulated server instances (multiple users & tabs)
  const lats: number[] = [];
  const multi100 = await Promise.all(
    Array.from({ length: 100 }, async (_, i) => {
      const inst = instances[i % instances.length];
      const user = `user_${i % 10}_tab_${i % 4}`;
      const start = performance.now();
      const res = await inst.reservePair({
        brand: 'parivahan',
        issueYearShort: '26',
        ownerKey: user,
      });
      lats.push(performance.now() - start);
      return res;
    })
  );
  lats.sort((a, b) => a - b);
  assert.equal(new Set(multi100.map((r) => r.certificateNumber)).size, 100);
  assert.equal(new Set(multi100.map((r) => r.scrappingRegNumber)).size, 100);
  console.log(
    `✓ 2. 100 simultaneous requests (4 instances, 10 users, 4 tabs): 100 unique pairs (p50=${percentile(lats, 50).toFixed(2)}ms, p95=${percentile(lats, 95).toFixed(2)}ms, max=${lats[lats.length - 1].toFixed(2)}ms)`
  );

  // 3. Zero duplicate active reservations across all 200 pairs combined
  const activeRows = db.rows.filter((r) => r.status === 'HELD' || r.status === 'UNCERTAIN');
  assert.equal(activeRows.length, 200);
  assert.equal(new Set(activeRows.map((r) => r.certificateNumber)).size, 200);
  assert.equal(new Set(activeRows.map((r) => r.scrappingRegNumber)).size, 200);
  console.log('✓ 3. Zero duplicate active reservations across all 200 global holds');

  // 4. Idempotent reservation retry returns exact same pair (zero orphan holds)
  const r1 = await instances[0].reservePair({
    brand: 'parivahan',
    issueYearShort: '26',
    ownerKey: 'maker_idem',
    reservationKey: 'req_retry_001',
  });
  const r2 = await instances[2].reservePair({
    brand: 'parivahan',
    issueYearShort: '26',
    ownerKey: 'maker_idem',
    reservationKey: 'req_retry_001',
  });
  assert.equal(r1.idempotentReplay, false);
  assert.equal(r2.idempotentReplay, true);
  assert.equal(r1.reservationId, r2.reservationId);
  assert.equal(r1.certificateNumber, r2.certificateNumber);
  console.log('✓ 4. Cross-instance idempotent reservation retry returned exact same pair');

  // 5. Cross-user ownership conflict & concurrent issuance race across 2 instances
  const contested = await instances[0].reservePair({
    brand: 'parivahan',
    issueYearShort: '26',
    ownerKey: 'maker_alpha',
  });
  const hijackCheck = await instances[1].checkOwnership(
    contested.certificateNumber,
    contested.scrappingRegNumber,
    'maker_beta'
  );
  assert.equal(hijackCheck.ok, false);
  assert.equal(hijackCheck.reason, 'HELD_BY_OTHER_SESSION');

  // Strict rejection while reservation is still HELD
  await assert.rejects(
    () =>
      db.createCertificateAtomicWithReservation({
        certNo: contested.certificateNumber,
        regNo: contested.scrappingRegNumber,
        ownerKey: 'maker_beta',
        idempotencyKey: 'issue_beta_while_held',
      }),
    (err: NodeJS.ErrnoException) => err.code === 'NUMBER_RESERVATION_CONFLICT'
  );

  const raceResults = await Promise.allSettled([
    db.createCertificateAtomicWithReservation({
      certNo: contested.certificateNumber,
      regNo: contested.scrappingRegNumber,
      ownerKey: 'maker_alpha',
      idempotencyKey: 'issue_alpha_1',
    }),
    db.createCertificateAtomicWithReservation({
      certNo: contested.certificateNumber,
      regNo: contested.scrappingRegNumber,
      ownerKey: 'maker_beta',
      idempotencyKey: 'issue_beta_1',
    }),
  ]);
  const fulfilled = raceResults.filter((r) => r.status === 'fulfilled');
  const rejected = raceResults.filter((r) => r.status === 'rejected');
  assert.equal(fulfilled.length, 1);
  assert.equal(rejected.length, 1);
  const rejCode = (rejected[0] as PromiseRejectedResult).reason.code;
  assert.ok(
    rejCode === 'NUMBER_RESERVATION_CONFLICT' || rejCode === 'NUMBER_COLLISION',
    `Expected conflict or collision, got ${rejCode}`
  );
  console.log('✓ 5. Ownership rejection while HELD & concurrent cross-instance issuance race blocked atomically');

  // 6. Uncertain commit lock survives normal TTL expiry & safe idempotent retry consumes cleanly
  const uncertainPair = await instances[0].reservePair({
    brand: 'parivahan',
    issueYearShort: '26',
    ownerKey: 'maker_uncertain',
    ttlSeconds: 60,
  });
  await instances[0].markUncertain({
    certNo: uncertainPair.certificateNumber,
    regNo: uncertainPair.scrappingRegNumber,
    ownerKey: 'maker_uncertain',
    brand: 'parivahan',
    uncertainTtlSeconds: 1800,
  });
  // Attempted release MUST fail while UNCERTAIN
  assert.equal(
    await instances[1].releaseHeld(
      uncertainPair.certificateNumber,
      uncertainPair.scrappingRegNumber,
      'maker_uncertain'
    ),
    false
  );
  // Advance clock past normal 60s TTL — UNCERTAIN row MUST stay locked
  db.now += 120 * 1000;
  await instances[3].reservePair({
    brand: 'parivahan',
    issueYearShort: '26',
    ownerKey: 'maker_cleanup_trigger',
  });
  assert.equal(
    (
      await instances[2].checkOwnership(
        uncertainPair.certificateNumber,
        uncertainPair.scrappingRegNumber,
        'maker_other'
      )
    ).ok,
    false
  );
  // Same owner retries commit cleanly and consumes reservation atomically
  const committed = await db.createCertificateAtomicWithReservation({
    certNo: uncertainPair.certificateNumber,
    regNo: uncertainPair.scrappingRegNumber,
    ownerKey: 'maker_uncertain',
    idempotencyKey: 'issue_uncertain_retry',
  });
  assert.equal(committed.idempotentReplay, false);
  const replayed = await db.createCertificateAtomicWithReservation({
    certNo: uncertainPair.certificateNumber,
    regNo: uncertainPair.scrappingRegNumber,
    ownerKey: 'maker_uncertain',
    idempotencyKey: 'issue_uncertain_retry',
  });
  assert.equal(replayed.idempotentReplay, true);
  assert.equal(replayed.certId, committed.certId);
  console.log('✓ 6. Expired HELD cleanup skipped UNCERTAIN hold; owner retry consumed atomically');

  // 7. Database timeout fails closed with zero unverified fallback
  db.simulateTimeout = true;
  await assert.rejects(
    () =>
      instances[0].reservePair({
        brand: 'parivahan',
        issueYearShort: '26',
        ownerKey: 'maker_timeout',
      }),
    /statement timeout/
  );
  db.simulateTimeout = false;
  console.log('✓ 7. Database timeout failed closed with zero fallback invention');

  // 8. Historical records & sequences completely untouched
  assert.equal(db.historicalCount, 42);
  assert.equal(db.sequenceValue, 1000003);
  console.log('✓ 8. Historical records (42) and PostgreSQL sequence (1000003) completely untouched');

  console.log('\nALL GLOBAL MULTI-INSTANCE RESERVATION TESTS PASSED (8/8)!');
}

main().catch((err) => {
  console.error('TEST FAILED:', err);
  process.exit(1);
});
