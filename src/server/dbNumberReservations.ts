import type { SupabaseClient } from '@supabase/supabase-js';
import type { CandidateNumbers, CertificateBrand } from '../shared/types.ts';

/**
 * Opt-in global database-backed reservation contract matching
 * `supabase/migrations/002_random_number_reservations.sql`.
 *
 * NOT wired into the live production route path until migration 002 is
 * explicitly approved and applied on Supabase project rhgfmdglxzqyedcjtmob.
 */

export interface GlobalReservedPair extends CandidateNumbers {
  reservationId: string;
  status: 'HELD' | 'UNCERTAIN' | 'CONSUMED' | 'RELEASED';
  idempotentReplay: boolean;
}

export interface GlobalReserveParams {
  brand: CertificateBrand;
  issueYearShort: string;
  ownerKey: string;
  excludeCert?: string;
  excludeReg?: string;
  ttlSeconds?: number;
  reservationKey?: string;
}

export type GlobalOwnershipCheck =
  | { ok: true }
  | {
      ok: false;
      reason: 'OWNER_KEY_REQUIRED' | 'HELD_BY_OTHER_SESSION' | 'ALREADY_CONSUMED';
      status?: string;
      expiresAt?: string;
    };

export interface GlobalReservationBackend {
  reservePair(params: GlobalReserveParams): Promise<GlobalReservedPair>;
  checkOwnership(
    certNo: string,
    regNo: string,
    ownerKey: string
  ): Promise<GlobalOwnershipCheck>;
  markUncertain(params: {
    certNo: string;
    regNo: string;
    ownerKey: string;
    brand: CertificateBrand;
    issueYearShort?: string;
    uncertainTtlSeconds?: number;
  }): Promise<boolean>;
  releaseHeld(certNo: string, regNo: string, ownerKey: string): Promise<boolean>;
}

function classifyRpcError(message: string): NodeJS.ErrnoException {
  const err = new Error(message) as NodeJS.ErrnoException;
  if (message.includes('RESERVATION_OWNERSHIP_CONFLICT')) {
    err.code = 'NUMBER_RESERVATION_CONFLICT';
  } else if (message.includes('RESERVATION_PAIR_MISMATCH')) {
    err.code = 'NUMBER_RESERVATION_CONFLICT';
  } else if (message.includes('NUMBER_COLLISION')) {
    err.code = 'NUMBER_COLLISION';
  } else if (message.includes('NUMBER_GENERATION_EXHAUSTED')) {
    err.code = 'NUMBER_GENERATION_EXHAUSTED';
  } else if (message.includes('OWNER_KEY_REQUIRED')) {
    err.code = 'OWNER_KEY_REQUIRED';
  } else if (message.includes('IDEMPOTENCY_PAYLOAD_MISMATCH')) {
    err.code = 'IDEMPOTENCY_PAYLOAD_MISMATCH';
  } else if (message.includes('DUPLICATE_VEHICLE_REGISTRATION')) {
    err.code = 'DUPLICATE_VEHICLE_REGISTRATION';
  }
  return err;
}

/**
 * Production Supabase RPC adapter for migration 002 (service_role client only).
 */
export class SupabaseRpcReservationBackend implements GlobalReservationBackend {
  constructor(private readonly client: SupabaseClient) {}

  async reservePair(params: GlobalReserveParams): Promise<GlobalReservedPair> {
    const { data, error } = await this.client.rpc('reserve_random_certificate_pair', {
      p_brand: params.brand,
      p_issue_year_short: params.issueYearShort,
      p_owner_key: params.ownerKey,
      p_exclude_cert: params.excludeCert ?? null,
      p_exclude_reg: params.excludeReg ?? null,
      p_ttl_seconds: params.ttlSeconds ?? 900,
      p_reservation_key: params.reservationKey ?? null,
    });
    if (error || !data) {
      throw classifyRpcError(
        `Supabase reserve_random_certificate_pair failed: ${error?.message ?? 'empty response'}`
      );
    }
    return data as GlobalReservedPair;
  }

  async checkOwnership(
    certNo: string,
    regNo: string,
    ownerKey: string
  ): Promise<GlobalOwnershipCheck> {
    const { data, error } = await this.client.rpc('check_number_reservation_ownership', {
      p_cert_no: certNo,
      p_reg_no: regNo,
      p_owner_key: ownerKey,
    });
    if (error || !data) {
      throw classifyRpcError(
        `Supabase check_number_reservation_ownership failed: ${error?.message ?? 'empty response'}`
      );
    }
    return data as GlobalOwnershipCheck;
  }

  async markUncertain(params: {
    certNo: string;
    regNo: string;
    ownerKey: string;
    brand: CertificateBrand;
    issueYearShort?: string;
    uncertainTtlSeconds?: number;
  }): Promise<boolean> {
    const { data, error } = await this.client.rpc('mark_number_reservation_uncertain', {
      p_cert_no: params.certNo,
      p_reg_no: params.regNo,
      p_owner_key: params.ownerKey,
      p_brand: params.brand,
      p_issue_year_short: params.issueYearShort ?? null,
      p_uncertain_ttl_seconds: params.uncertainTtlSeconds ?? 1800,
    });
    if (error) {
      throw classifyRpcError(
        `Supabase mark_number_reservation_uncertain failed: ${error.message}`
      );
    }
    return Boolean(data);
  }

  async releaseHeld(certNo: string, regNo: string, ownerKey: string): Promise<boolean> {
    const { data, error } = await this.client.rpc('release_number_reservation', {
      p_cert_no: certNo,
      p_reg_no: regNo,
      p_owner_key: ownerKey,
    });
    if (error) {
      throw classifyRpcError(`Supabase release_number_reservation failed: ${error.message}`);
    }
    return Boolean(data);
  }
}
