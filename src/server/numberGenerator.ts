import type { CandidateNumbers, CertificateBrand } from '../shared/types.ts';
import {
  generateRandomCertificateNumber,
  generateRandomScrappingRegNumber,
} from './crypto.ts';
import type { RegistryStore } from './store.ts';

export const DEFAULT_HOLD_TTL_MS = 15 * 60 * 1000; // 15 minutes
export const DEFAULT_UNCERTAIN_HOLD_TTL_MS = 30 * 60 * 1000; // 30 minutes
export const DEFAULT_RECENT_EXCLUSION_TTL_MS = 60 * 1000; // 60 seconds
export const DEFAULT_MAX_GENERATION_ATTEMPTS = 25;
export const DEFAULT_MAX_HOLDS_PER_OWNER = 25;
export const DEFAULT_MAX_TOTAL_HOLDS = 5000;

export interface NumberReservationHold {
  certNo: string;
  regNo: string;
  ownerKey: string;
  brand: CertificateBrand;
  createdAt: number;
  expiresAt: number;
  uncertainCommit: boolean;
}

export interface ReserveRandomPairOptions {
  issueDate?: string;
  brand?: CertificateBrand;
  ownerKey: string;
  excludeCert?: string;
  excludeReg?: string;
  now?: number;
  certGenerator?: (issueDate: string | undefined, brand: CertificateBrand) => {
    certificateNumber: string;
    issueYearShort: string;
  };
  regGenerator?: (brand: CertificateBrand) => string;
}

export interface NumberLedgerConfig {
  holdTtlMs?: number;
  uncertainHoldTtlMs?: number;
  recentExclusionTtlMs?: number;
  maxGenerationAttempts?: number;
  maxHoldsPerOwner?: number;
  maxTotalHolds?: number;
}

export type OwnershipCheckResult =
  | { ok: true }
  | { ok: false; reason: 'HELD_BY_OTHER_SESSION' };

function normalizeToken(value?: string): string | undefined {
  if (!value) return undefined;
  const trimmed = value.trim().toUpperCase();
  return trimmed ? trimmed : undefined;
}

/**
 * CSPRNG unique certificate & scrapping registration number reservation ledger.
 *
 * Design notes:
 * - Does NOT insert pre-reservation rows into `reserved_certificate_numbers` or
 *   `reserved_scrapping_numbers`, because `create_certificate_atomic` rejects
 *   any candidate already present in those permanent ledger tables.
 * - Uses parallel O(log N) single-key indexed PK/UNIQUE lookups against the
 *   authoritative store before claiming a pair synchronously in memory.
 * - PostgreSQL UNIQUE / PRIMARY KEY constraints inside `create_certificate_atomic`
 *   remain the final authoritative arbiter across serverless instances.
 * - Ambiguous/timed-out writes call `markCommitUncertain()` so held numbers are
 *   never prematurely released for reuse.
 */
export class RandomNumberReservationLedger {
  private readonly holdTtlMs: number;
  private readonly uncertainHoldTtlMs: number;
  private readonly recentExclusionTtlMs: number;
  private readonly maxGenerationAttempts: number;
  private readonly maxHoldsPerOwner: number;
  private readonly maxTotalHolds: number;

  private readonly heldCerts = new Map<string, NumberReservationHold>();
  private readonly heldRegs = new Map<string, NumberReservationHold>();
  private readonly inFlightCerts = new Set<string>();
  private readonly inFlightRegs = new Set<string>();
  private readonly recentExclusions = new Map<string, number>();

  constructor(config: NumberLedgerConfig = {}) {
    this.holdTtlMs = config.holdTtlMs ?? DEFAULT_HOLD_TTL_MS;
    this.uncertainHoldTtlMs = config.uncertainHoldTtlMs ?? DEFAULT_UNCERTAIN_HOLD_TTL_MS;
    this.recentExclusionTtlMs = config.recentExclusionTtlMs ?? DEFAULT_RECENT_EXCLUSION_TTL_MS;
    this.maxGenerationAttempts = config.maxGenerationAttempts ?? DEFAULT_MAX_GENERATION_ATTEMPTS;
    this.maxHoldsPerOwner = config.maxHoldsPerOwner ?? DEFAULT_MAX_HOLDS_PER_OWNER;
    this.maxTotalHolds = config.maxTotalHolds ?? DEFAULT_MAX_TOTAL_HOLDS;
  }

  prune(now = Date.now()): void {
    for (const [certNo, hold] of this.heldCerts.entries()) {
      if (hold.expiresAt <= now) {
        this.heldCerts.delete(certNo);
        const regHold = this.heldRegs.get(hold.regNo);
        if (regHold === hold) {
          this.heldRegs.delete(hold.regNo);
        }
      }
    }
    for (const [regNo, hold] of this.heldRegs.entries()) {
      if (hold.expiresAt <= now) {
        this.heldRegs.delete(regNo);
      }
    }
    for (const [key, expiresAt] of this.recentExclusions.entries()) {
      if (expiresAt <= now) {
        this.recentExclusions.delete(key);
      }
    }
  }

  private releaseSingleHoldIfOwned(
    certNo: string | undefined,
    regNo: string | undefined,
    ownerKey: string,
    now: number
  ): void {
    if (certNo) {
      const existing = this.heldCerts.get(certNo);
      if (existing && existing.ownerKey === ownerKey && !existing.uncertainCommit) {
        this.heldCerts.delete(certNo);
        if (this.heldRegs.get(existing.regNo) === existing) {
          this.heldRegs.delete(existing.regNo);
        }
      }
      this.recentExclusions.set(`cert:${certNo}`, now + this.recentExclusionTtlMs);
    }
    if (regNo) {
      const existing = this.heldRegs.get(regNo);
      if (existing && existing.ownerKey === ownerKey && !existing.uncertainCommit) {
        this.heldRegs.delete(regNo);
        if (this.heldCerts.get(existing.certNo) === existing) {
          this.heldCerts.delete(existing.certNo);
        }
      }
      this.recentExclusions.set(`reg:${regNo}`, now + this.recentExclusionTtlMs);
    }
  }

  private enforceCapacityLimits(ownerKey: string): void {
    // Per-owner eviction of oldest non-uncertain holds
    const ownerHolds: NumberReservationHold[] = [];
    for (const hold of this.heldCerts.values()) {
      if (hold.ownerKey === ownerKey && !hold.uncertainCommit) {
        ownerHolds.push(hold);
      }
    }
    if (ownerHolds.length >= this.maxHoldsPerOwner) {
      ownerHolds.sort((a, b) => a.createdAt - b.createdAt);
      const toDrop = ownerHolds.length - this.maxHoldsPerOwner + 1;
      for (let i = 0; i < toDrop; i++) {
        const drop = ownerHolds[i];
        this.heldCerts.delete(drop.certNo);
        if (this.heldRegs.get(drop.regNo) === drop) {
          this.heldRegs.delete(drop.regNo);
        }
      }
    }

    // Global cap eviction of oldest non-uncertain holds
    if (this.heldCerts.size >= this.maxTotalHolds) {
      const candidates: NumberReservationHold[] = [];
      for (const hold of this.heldCerts.values()) {
        if (!hold.uncertainCommit) {
          candidates.push(hold);
        }
      }
      candidates.sort((a, b) => a.createdAt - b.createdAt);
      const toDrop = Math.min(candidates.length, this.heldCerts.size - this.maxTotalHolds + 1);
      for (let i = 0; i < toDrop; i++) {
        const drop = candidates[i];
        this.heldCerts.delete(drop.certNo);
        if (this.heldRegs.get(drop.regNo) === drop) {
          this.heldRegs.delete(drop.regNo);
        }
      }
    }
  }

  private isLocallyBlocked(
    certNo: string,
    regNo: string,
    excludeCert: string | undefined,
    excludeReg: string | undefined
  ): boolean {
    if (excludeCert && certNo === excludeCert) return true;
    if (excludeReg && regNo === excludeReg) return true;
    if (this.recentExclusions.has(`cert:${certNo}`)) return true;
    if (this.recentExclusions.has(`reg:${regNo}`)) return true;
    if (this.inFlightCerts.has(certNo) || this.inFlightRegs.has(regNo)) return true;
    if (this.heldCerts.has(certNo) || this.heldRegs.has(regNo)) return true;
    return false;
  }

  async reserveFreshPair(
    store: Pick<
      RegistryStore,
      | 'isCertNumberReserved'
      | 'isScrappingRegReserved'
      | 'getCertificateByNumber'
      | 'hasCertificateWithCertNumber'
      | 'hasCertificateWithScrappingReg'
    >,
    options: ReserveRandomPairOptions
  ): Promise<CandidateNumbers> {
    const now = options.now ?? Date.now();
    const brand: CertificateBrand = options.brand ?? 'parivahan';
    const ownerKey = options.ownerKey.trim() || 'anonymous_session';
    const excludeCert = normalizeToken(options.excludeCert);
    const excludeReg = normalizeToken(options.excludeReg);
    const certGen = options.certGenerator ?? generateRandomCertificateNumber;
    const regGen = options.regGenerator ?? generateRandomScrappingRegNumber;

    this.prune(now);

    // Release ONLY the caller's explicitly replaced unused pair (never another tab's or uncertain hold)
    if (excludeCert || excludeReg) {
      this.releaseSingleHoldIfOwned(excludeCert, excludeReg, ownerKey, now);
    }

    for (let attempt = 0; attempt < this.maxGenerationAttempts; attempt++) {
      const generatedCert = certGen(options.issueDate, brand);
      const certNo = generatedCert.certificateNumber.trim().toUpperCase();
      const regNo = regGen(brand).trim().toUpperCase();
      const issueYearShort = generatedCert.issueYearShort;

      if (this.isLocallyBlocked(certNo, regNo, excludeCert, excludeReg)) {
        continue;
      }

      // Synchronously reserve in-flight slots before awaiting DB so concurrent
      // requests never waste a DB round trip on the same candidate pair.
      this.inFlightCerts.add(certNo);
      this.inFlightRegs.add(regNo);
      try {
        const [certReserved, regReserved, certExists, regExists] = await Promise.all([
          store.isCertNumberReserved(certNo),
          store.isScrappingRegReserved(regNo),
          store.hasCertificateWithCertNumber
            ? store.hasCertificateWithCertNumber(certNo)
            : store.getCertificateByNumber(certNo).then((row) => Boolean(row)),
          store.hasCertificateWithScrappingReg
            ? store.hasCertificateWithScrappingReg(regNo)
            : Promise.resolve(false),
        ]);

        if (certReserved || regReserved || certExists || regExists) {
          // Remember collision briefly so subsequent clicks don't re-probe it
          if (certReserved || certExists) {
            this.recentExclusions.set(`cert:${certNo}`, now + this.recentExclusionTtlMs);
          }
          if (regReserved || regExists) {
            this.recentExclusions.set(`reg:${regNo}`, now + this.recentExclusionTtlMs);
          }
          continue;
        }

        // Re-check synchronous claim maps after await before committing hold
        const postAwaitNow = options.now ?? Date.now();
        this.prune(postAwaitNow);
        if (this.heldCerts.has(certNo) || this.heldRegs.has(regNo)) {
          continue;
        }

        this.enforceCapacityLimits(ownerKey);
        const expiresAt = postAwaitNow + this.holdTtlMs;
        const hold: NumberReservationHold = {
          certNo,
          regNo,
          ownerKey,
          brand,
          createdAt: postAwaitNow,
          expiresAt,
          uncertainCommit: false,
        };
        this.heldCerts.set(certNo, hold);
        this.heldRegs.set(regNo, hold);

        return {
          brand,
          certificateNumber: certNo,
          scrappingRegNumber: regNo,
          issueYearShort,
          reservedUntil: new Date(expiresAt).toISOString(),
          generationMode: 'csprng_unique',
        };
      } finally {
        this.inFlightCerts.delete(certNo);
        this.inFlightRegs.delete(regNo);
      }
    }

    const err = new Error(
      `Unable to generate a unique random certificate number after ${this.maxGenerationAttempts} attempts.`
    ) as NodeJS.ErrnoException;
    err.code = 'NUMBER_GENERATION_EXHAUSTED';
    throw err;
  }

  checkOwnershipForCommit(
    certNo: string,
    regNo: string,
    ownerKey: string,
    now = Date.now()
  ): OwnershipCheckResult {
    this.prune(now);
    const normCert = normalizeToken(certNo);
    const normReg = normalizeToken(regNo);
    if (normCert) {
      const hold = this.heldCerts.get(normCert);
      if (hold && hold.ownerKey !== ownerKey) {
        return { ok: false, reason: 'HELD_BY_OTHER_SESSION' };
      }
    }
    if (normReg) {
      const hold = this.heldRegs.get(normReg);
      if (hold && hold.ownerKey !== ownerKey) {
        return { ok: false, reason: 'HELD_BY_OTHER_SESSION' };
      }
    }
    return { ok: true };
  }

  markCommitUncertain(
    certNo: string,
    regNo: string,
    ownerKey: string,
    brand: CertificateBrand,
    now = Date.now()
  ): void {
    const normCert = normalizeToken(certNo);
    const normReg = normalizeToken(regNo);
    if (!normCert || !normReg) return;
    const expiresAt = now + this.uncertainHoldTtlMs;
    const existing = this.heldCerts.get(normCert);
    if (existing && existing.ownerKey === ownerKey) {
      existing.uncertainCommit = true;
      existing.expiresAt = Math.max(existing.expiresAt, expiresAt);
      this.heldRegs.set(normReg, existing);
      return;
    }
    const hold: NumberReservationHold = {
      certNo: normCert,
      regNo: normReg,
      ownerKey,
      brand,
      createdAt: now,
      expiresAt,
      uncertainCommit: true,
    };
    this.heldCerts.set(normCert, hold);
    this.heldRegs.set(normReg, hold);
  }

  releaseAfterCommit(certNo: string | undefined, regNo: string | undefined): void {
    const normCert = normalizeToken(certNo);
    const normReg = normalizeToken(regNo);
    if (normCert) {
      this.heldCerts.delete(normCert);
    }
    if (normReg) {
      this.heldRegs.delete(normReg);
    }
  }

  getActiveHoldCounts(now = Date.now()): { certHolds: number; regHolds: number; uncertainHolds: number } {
    this.prune(now);
    let uncertainHolds = 0;
    for (const hold of this.heldCerts.values()) {
      if (hold.uncertainCommit) uncertainHolds++;
    }
    return {
      certHolds: this.heldCerts.size,
      regHolds: this.heldRegs.size,
      uncertainHolds,
    };
  }
}

export function createNumberReservationLedger(
  config?: NumberLedgerConfig
): RandomNumberReservationLedger {
  return new RandomNumberReservationLedger(config);
}

export const defaultNumberReservationLedger = new RandomNumberReservationLedger();
