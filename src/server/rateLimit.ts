import crypto from 'node:crypto';
import type {
  AuthRateLimitRecord,
  AuthRateLimitScope,
  RegistryStore,
} from './store.ts';

interface AttemptBucket {
  failures: number[];
  lockedUntil: number;
  softLockCycles: number;
  lastFailureAt: number;
}

const WINDOW_MS = 15 * 60 * 1000; // 15-minute rolling brute-force window
const SOFT_LIMIT_FAILURES = 5; // 5 consecutive failures before short cooldown
const SOFT_COOLDOWN_MS = 60 * 1000; // 60 seconds (prevents stranding owner on typos)
const HARD_COOLDOWN_MS = 5 * 60 * 1000; // 5 minutes (mitigates sustained brute-force attacks)

const MAX_LOCAL_BUCKETS = 5000;
const buckets = new Map<string, AttemptBucket>();

function pruneLocalBuckets(now: number): void {
  if (buckets.size < MAX_LOCAL_BUCKETS) return;
  for (const [k, b] of buckets.entries()) {
    pruneBucket(b, now);
    if (isBucketEmpty(b)) {
      buckets.delete(k);
    }
  }
  while (buckets.size >= MAX_LOCAL_BUCKETS) {
    const oldestKey = buckets.keys().next().value;
    if (oldestKey === undefined) break;
    buckets.delete(oldestKey);
  }
}

export function hashRateLimitKey(key: string): string {
  return crypto.createHash('sha256').update(key).digest('hex').slice(0, 40);
}

/**
 * Prunes expired failure timestamps and resets an expired cooldown cleanly so
 * legitimate users get a fresh attempt cycle after serving a cooldown instead of
 * being re-locked immediately on the very next attempt.
 *
 * Returns true if the bucket state changed.
 */
function pruneBucket(bucket: AttemptBucket, now: number): boolean {
  let changed = false;

  if (bucket.lockedUntil > 0 && now >= bucket.lockedUntil) {
    bucket.lockedUntil = 0;
    // Clear the completed cycle's failures so waiting out a cooldown grants a fresh cycle
    if (bucket.failures.length > 0) {
      bucket.failures = [];
    }
    changed = true;
  }

  const prevLen = bucket.failures.length;
  bucket.failures = bucket.failures.filter((ts) => now - ts < WINDOW_MS);
  if (bucket.failures.length !== prevLen) {
    changed = true;
  }

  if (
    bucket.softLockCycles > 0 &&
    bucket.lockedUntil === 0 &&
    bucket.lastFailureAt > 0 &&
    now - bucket.lastFailureAt >= WINDOW_MS
  ) {
    bucket.softLockCycles = 0;
    changed = true;
  }

  return changed;
}

function isBucketEmpty(bucket: AttemptBucket): boolean {
  return bucket.failures.length === 0 && bucket.lockedUntil === 0 && bucket.softLockCycles === 0;
}

function evaluateBucket(
  bucket: AttemptBucket | undefined,
  now: number
): {
  allowed: boolean;
  retryAfterSeconds: number;
  remainingAttempts: number;
  changed: boolean;
} {
  if (!bucket) {
    return {
      allowed: true,
      retryAfterSeconds: 0,
      remainingAttempts: SOFT_LIMIT_FAILURES,
      changed: false,
    };
  }

  const changed = pruneBucket(bucket, now);
  if (bucket.lockedUntil > now) {
    return {
      allowed: false,
      retryAfterSeconds: Math.max(1, Math.ceil((bucket.lockedUntil - now) / 1000)),
      remainingAttempts: 0,
      changed,
    };
  }

  return {
    allowed: true,
    retryAfterSeconds: 0,
    remainingAttempts: Math.max(1, SOFT_LIMIT_FAILURES - bucket.failures.length),
    changed,
  };
}

function applyFailureToBucket(
  bucket: AttemptBucket,
  now: number
): {
  locked: boolean;
  retryAfterSeconds: number;
  remainingAttempts: number;
} {
  pruneBucket(bucket, now);
  bucket.failures.push(now);
  bucket.lastFailureAt = now;

  if (bucket.failures.length >= SOFT_LIMIT_FAILURES) {
    bucket.softLockCycles += 1;
    const cooldownMs = bucket.softLockCycles >= 2 ? HARD_COOLDOWN_MS : SOFT_COOLDOWN_MS;
    bucket.lockedUntil = now + cooldownMs;
    return {
      locked: true,
      retryAfterSeconds: Math.ceil(cooldownMs / 1000),
      remainingAttempts: 0,
    };
  }

  return {
    locked: false,
    retryAfterSeconds: 0,
    remainingAttempts: Math.max(0, SOFT_LIMIT_FAILURES - bucket.failures.length),
  };
}

function recordToBucket(rec: AuthRateLimitRecord): AttemptBucket {
  return {
    failures: Array.isArray(rec.failures)
      ? rec.failures.filter((n): n is number => typeof n === 'number' && Number.isFinite(n))
      : [],
    lockedUntil: typeof rec.lockedUntil === 'number' && Number.isFinite(rec.lockedUntil) ? rec.lockedUntil : 0,
    softLockCycles:
      typeof rec.softLockCycles === 'number' && Number.isFinite(rec.softLockCycles)
        ? rec.softLockCycles
        : 0,
    lastFailureAt:
      typeof rec.lastFailureAt === 'number' && Number.isFinite(rec.lastFailureAt)
        ? rec.lastFailureAt
        : 0,
  };
}

export function checkRateLimit(key: string): {
  allowed: boolean;
  retryAfterSeconds: number;
  remainingAttempts: number;
} {
  const now = Date.now();
  const bucket = buckets.get(key);
  const res = evaluateBucket(bucket, now);
  if (bucket && isBucketEmpty(bucket)) {
    buckets.delete(key);
  }
  return {
    allowed: res.allowed,
    retryAfterSeconds: res.retryAfterSeconds,
    remainingAttempts: res.remainingAttempts,
  };
}

export function recordAuthFailure(key: string): {
  locked: boolean;
  retryAfterSeconds: number;
  remainingAttempts: number;
} {
  const now = Date.now();
  let bucket = buckets.get(key);
  if (!bucket) {
    pruneLocalBuckets(now);
    bucket = { failures: [], lockedUntil: 0, softLockCycles: 0, lastFailureAt: 0 };
    buckets.set(key, bucket);
  }
  return applyFailureToBucket(bucket, now);
}

export function clearAuthFailures(key: string): void {
  buckets.delete(key);
}

export function clearAllAuthFailures(): void {
  buckets.clear();
}

/**
 * Serverless-safe shared rate-limit check backed by Supabase (`auth_rate_limits`)
 * with graceful fallback to process-local memory on transient storage errors.
 * Performs 0 database writes on normal clean logins.
 */
export async function checkRateLimitShared(
  store: RegistryStore,
  key: string
): Promise<{
  allowed: boolean;
  retryAfterSeconds: number;
  remainingAttempts: number;
  hasSharedRecord: boolean;
}> {
  const now = Date.now();
  const keyHash = hashRateLimitKey(key);

  if (store.mode !== 'supabase_unconfigured') {
    try {
      const stored = await store.getAuthRateLimit(keyHash);
      if (!stored) {
        buckets.delete(key);
        return {
          allowed: true,
          retryAfterSeconds: 0,
          remainingAttempts: SOFT_LIMIT_FAILURES,
          hasSharedRecord: false,
        };
      }

      const bucket = recordToBucket(stored);
      const res = evaluateBucket(bucket, now);

      if (isBucketEmpty(bucket)) {
        buckets.delete(key);
        await store.deleteAuthRateLimit(keyHash).catch(() => undefined);
        return {
          allowed: true,
          retryAfterSeconds: 0,
          remainingAttempts: SOFT_LIMIT_FAILURES,
          hasSharedRecord: false,
        };
      }

      if (!buckets.has(key)) pruneLocalBuckets(now);
      buckets.set(key, bucket);
      if (res.changed) {
        await store
          .saveAuthRateLimit({
            keyHash,
            scope: stored.scope,
            failures: bucket.failures,
            lockedUntil: bucket.lockedUntil,
            softLockCycles: bucket.softLockCycles,
            lastFailureAt: bucket.lastFailureAt,
            updatedAt: new Date(now).toISOString(),
          })
          .catch(() => undefined);
      }

      return {
        allowed: res.allowed,
        retryAfterSeconds: res.retryAfterSeconds,
        remainingAttempts: res.remainingAttempts,
        hasSharedRecord: true,
      };
    } catch {
      // Fall through to process-local limiter on transient Supabase outage
    }
  }

  const local = checkRateLimit(key);
  return { ...local, hasSharedRecord: false };
}

export async function recordAuthFailureShared(
  store: RegistryStore,
  key: string,
  scope: AuthRateLimitScope
): Promise<{
  locked: boolean;
  retryAfterSeconds: number;
  remainingAttempts: number;
}> {
  const now = Date.now();
  const keyHash = hashRateLimitKey(key);

  if (store.mode !== 'supabase_unconfigured') {
    try {
      const stored = await store.getAuthRateLimit(keyHash);
      const bucket = stored
        ? recordToBucket(stored)
        : { failures: [], lockedUntil: 0, softLockCycles: 0, lastFailureAt: 0 };

      const result = applyFailureToBucket(bucket, now);
      if (!buckets.has(key)) pruneLocalBuckets(now);
      buckets.set(key, bucket);

      await store.saveAuthRateLimit({
        keyHash,
        scope,
        failures: bucket.failures,
        lockedUntil: bucket.lockedUntil,
        softLockCycles: bucket.softLockCycles,
        lastFailureAt: bucket.lastFailureAt,
        updatedAt: new Date(now).toISOString(),
      });
      return result;
    } catch {
      // Fall through to process-local limiter on transient Supabase outage
    }
  }

  return recordAuthFailure(key);
}

export async function clearAuthFailuresShared(
  store: RegistryStore,
  key: string,
  hadSharedRecord = true
): Promise<void> {
  buckets.delete(key);
  if (!hadSharedRecord || store.mode === 'supabase_unconfigured') return;
  try {
    await store.deleteAuthRateLimit(hashRateLimitKey(key));
  } catch {
    // Non-fatal; successful login still proceeds
  }
}

export async function clearAllAuthFailuresShared(
  store: RegistryStore,
  scope?: AuthRateLimitScope
): Promise<number> {
  if (!scope) {
    buckets.clear();
  } else {
    const prefix = `${scope}:`;
    for (const key of Array.from(buckets.keys())) {
      if (key.startsWith(prefix)) {
        buckets.delete(key);
      }
    }
  }

  if (store.mode === 'supabase_unconfigured') return 0;
  try {
    return await store.clearAuthRateLimits(scope);
  } catch {
    return 0;
  }
}
