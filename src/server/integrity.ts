import type {
  CertificateCoreFields,
  CertificateFieldDiff,
  CertificateRecord,
  DatabaseIntegrityReport,
  IntegrityDiscrepancy,
  StagingRestoreComparison,
  StagingRestoreVerificationResult,
} from '../shared/types.ts';
import {
  computeSha256,
  normalizeVehicleRegNumber,
  resolveCertificateBrand,
  verifyCertificateCanonicalHash,
} from './crypto.ts';
import { StagingMemoryStore, type RegistryStore } from './store.ts';

export function extractCertificateCoreFields(cert: CertificateRecord): CertificateCoreFields {
  return {
    ownerName: cert.ownerName,
    ownerAddress: cert.ownerAddress,
    idProofType: cert.idProofType,
    idProofNumber: cert.idProofNumber,
    vehicleRegNumber: cert.vehicleRegNumber,
    make: cert.make,
    model: cert.model,
    manufactureYear: cert.manufactureYear,
    ...(cert.vehicleType !== undefined ? { vehicleType: cert.vehicleType } : {}),
    ...(cert.vehicleCondition !== undefined ? { vehicleCondition: cert.vehicleCondition } : {}),
    ...(cert.city !== undefined ? { city: cert.city } : {}),
    chassisNumber: cert.chassisNumber,
    engineNumber: cert.engineNumber,
    unhideChassisEngine: cert.unhideChassisEngine,
    rtoAuthority: cert.rtoAuthority,
    issueDate: cert.issueDate,
    handoverDate: cert.handoverDate,
    facilityName: cert.facilityName,
    facilityAddress: cert.facilityAddress,
    remarks: cert.remarks,
  };
}

const CERTIFICATE_CORE_KEYS: Array<keyof CertificateCoreFields> = [
  'ownerName',
  'ownerAddress',
  'idProofType',
  'idProofNumber',
  'vehicleRegNumber',
  'make',
  'model',
  'manufactureYear',
  'vehicleType',
  'vehicleCondition',
  'city',
  'chassisNumber',
  'engineNumber',
  'unhideChassisEngine',
  'rtoAuthority',
  'issueDate',
  'handoverDate',
  'facilityName',
  'facilityAddress',
  'remarks',
];

export function computeCertificateFieldDiffs(
  previous: CertificateCoreFields,
  next: CertificateCoreFields
): CertificateFieldDiff[] {
  const diffs: CertificateFieldDiff[] = [];
  for (const key of CERTIFICATE_CORE_KEYS) {
    const oldVal = String(previous[key] ?? '');
    const newVal = String(next[key] ?? '');
    if (oldVal !== newVal) {
      diffs.push({
        field: key,
        oldValue: oldVal,
        newValue: newVal,
      });
    }
  }
  return diffs;
}

export function computeChangedCertificateFields(
  previous: CertificateCoreFields,
  next: CertificateCoreFields
): string[] {
  return computeCertificateFieldDiffs(previous, next).map((d) => d.field);
}

/**
 * STRICTLY READ-ONLY DATABASE INTEGRITY AUDIT.
 * Never repairs, modifies, deletes, overwrites, or normalizes any document.
 */
export async function runReadOnlyIntegrityAudit(
  store: RegistryStore
): Promise<DatabaseIntegrityReport> {
  const auditedAt = new Date().toISOString();
  const [probe, certs, reserved, vehicleRegRecords, backups, auditLogs, systemErrors] =
    await Promise.all([
      store.ping(),
      store.getAllCertificates(),
      store.getAllReservedNumbers(),
      store.getAllVehicleRegistrationRecords().catch(() => []),
      store.listBackups(),
      store.getAuditLogs(500),
      store.getSystemErrors(200),
    ]);

  const discrepancies: IntegrityDiscrepancy[] = [];
  const seenCertNumbers = new Map<string, string>();
  const seenRegNumbers = new Map<string, string>();
  const seenVehicleRegs = new Map<string, CertificateRecord>();
  const uniqueVehicleRegSet = new Set<string>();
  const reservedCertSet = new Set(
    reserved.certNumbers.map((r) => r.certificateNumber.trim().toUpperCase())
  );
  const reservedRegSet = new Set(
    reserved.regNumbers.map((r) => r.scrappingRegNumber.trim().toUpperCase())
  );
  const vehicleRegRegistryMap = new Map(
    vehicleRegRecords.map((r) => [
      normalizeVehicleRegNumber(r.normalizedRegNumber || r.displayRegNumber),
      r,
    ])
  );
  const auditCertificateIds = new Set(
    auditLogs.map((l) => l.certificateId).filter((id): id is string => Boolean(id))
  );
  const auditCertificateNumbers = new Set(
    auditLogs
      .map((l) => l.certificateNumber?.trim().toUpperCase())
      .filter((num): num is string => Boolean(num))
  );

  let parivahanCertificates = 0;
  let scrapRouteCertificates = 0;
  let activeCertificates = 0;
  let archivedCertificates = 0;
  let cancelledCertificates = 0;
  let modifiedCertificates = 0;
  let integrityMismatches = 0;
  let duplicateWarnings = 0;
  let missingDrivePdfs = 0;

  for (const cert of certs) {
    const brand = resolveCertificateBrand(cert);
    if (brand === 'scrap_route') {
      scrapRouteCertificates++;
    } else {
      parivahanCertificates++;
    }

    if (cert.status === 'ACTIVE') activeCertificates++;
    else if (cert.status === 'SOFT_DELETED') archivedCertificates++;
    else if (cert.status === 'CANCELLED') cancelledCertificates++;

    if (cert.version > 1 || (cert.versionHistory && cert.versionHistory.length > 0)) {
      modifiedCertificates++;
    }

    // 1. Required fields check
    const requiredTextFields: Array<[string, unknown]> = [
      ['id', cert.id],
      ['certificateNumber', cert.certificateNumber],
      ['scrappingRegNumber', cert.scrappingRegNumber],
      ['ownerName', cert.ownerName],
      ['vehicleRegNumber', cert.vehicleRegNumber],
      ['make', cert.make],
      ['model', cert.model],
      ['chassisNumber', cert.chassisNumber],
      ['engineNumber', cert.engineNumber],
      ['issueDate', cert.issueDate],
      ['handoverDate', cert.handoverDate],
      ['qrToken', cert.qrToken],
      ['canonicalHash', cert.canonicalHash],
      ['createdAt', cert.createdAt],
    ];
    for (const [field, val] of requiredTextFields) {
      if (typeof val !== 'string' || !val.trim()) {
        integrityMismatches++;
        discrepancies.push({
          severity: 'CRITICAL',
          code: 'MISSING_REQUIRED_FIELD',
          certificateId: cert.id,
          certificateNumber: cert.certificateNumber,
          message: `Missing required field "${field}" on certificate ${cert.certificateNumber || cert.id}.`,
        });
      }
    }

    const normalizedCertNo = (cert.certificateNumber || '').trim().toUpperCase();
    const normalizedRegNo = (cert.scrappingRegNumber || '').trim().toUpperCase();
    const normalizedVehReg =
      cert.normalizedVehicleRegNumber || normalizeVehicleRegNumber(cert.vehicleRegNumber);

    if (normalizedVehReg) {
      uniqueVehicleRegSet.add(normalizedVehReg);
    }

    // 2. Duplicate certificate & scrapping reg number detection
    if (normalizedCertNo) {
      const existingOwnerId = seenCertNumbers.get(normalizedCertNo);
      if (existingOwnerId) {
        integrityMismatches++;
        duplicateWarnings++;
        discrepancies.push({
          severity: 'CRITICAL',
          code: 'DUPLICATE_CERTIFICATE_NUMBER',
          certificateId: cert.id,
          certificateNumber: normalizedCertNo,
          message: `Duplicate certificate number ${normalizedCertNo} detected across documents ${existingOwnerId} and ${cert.id}.`,
        });
      } else {
        seenCertNumbers.set(normalizedCertNo, cert.id);
      }
    }

    if (normalizedRegNo) {
      const existingRegOwnerId = seenRegNumbers.get(normalizedRegNo);
      if (existingRegOwnerId) {
        integrityMismatches++;
        duplicateWarnings++;
        discrepancies.push({
          severity: 'CRITICAL',
          code: 'DUPLICATE_SCRAPPING_REG_NUMBER',
          certificateId: cert.id,
          certificateNumber: normalizedCertNo,
          message: `Duplicate scrapping registration number ${normalizedRegNo} detected across documents ${existingRegOwnerId} and ${cert.id}.`,
        });
      } else {
        seenRegNumbers.set(normalizedRegNo, cert.id);
      }
    }

    // 2B. Duplicate vehicle registration number detection
    if (normalizedVehReg) {
      const priorCert = seenVehicleRegs.get(normalizedVehReg);
      if (priorCert) {
        const isAuthorizedException = Boolean(
          cert.duplicateOverrideReason && cert.duplicateOverrideApprovedBy
        );
        duplicateWarnings++;
        discrepancies.push({
          severity: isAuthorizedException ? 'WARNING' : 'WARNING',
          code: 'DUPLICATE_VEHICLE_REG_NUMBER',
          certificateId: cert.id,
          certificateNumber: normalizedCertNo,
          message: isAuthorizedException
            ? `Vehicle registration ${cert.vehicleRegNumber} also appears on ${priorCert.certificateNumber} (owner-authorized exception approved by ${cert.duplicateOverrideApprovedBy}).`
            : `Duplicate vehicle registration number ${cert.vehicleRegNumber} detected across ${priorCert.certificateNumber} and ${normalizedCertNo}.`,
          details: isAuthorizedException
            ? `Exception reason: ${cert.duplicateOverrideReason}`
            : `Owners: "${priorCert.ownerName}" vs "${cert.ownerName}"`,
        });
      } else {
        seenVehicleRegs.set(normalizedVehReg, cert);
      }
    }

    // 2C. Customer-to-certificate & registration-registry identity cross-check
    if (cert.originalRecord) {
      if (
        cert.originalRecord.certificateNumber.trim().toUpperCase() !== normalizedCertNo ||
        cert.originalRecord.brand !== brand
      ) {
        integrityMismatches++;
        discrepancies.push({
          severity: 'CRITICAL',
          code: 'CUSTOMER_CERTIFICATE_MISMATCH',
          certificateId: cert.id,
          certificateNumber: normalizedCertNo,
          message: `Certificate ${normalizedCertNo} does not match its immutable originalRecord identity (${cert.originalRecord.certificateNumber} / ${cert.originalRecord.brand}).`,
        });
      }
    }
    if (normalizedVehReg) {
      const regEntry = vehicleRegRegistryMap.get(normalizedVehReg);
      if (regEntry) {
        const pointsToThis =
          regEntry.certificateId === cert.id ||
          (regEntry.exceptionCertificateIds ?? []).includes(cert.id);
        if (!pointsToThis && !cert.duplicateOverrideReason) {
          discrepancies.push({
            severity: 'WARNING',
            code: 'CUSTOMER_CERTIFICATE_MISMATCH',
            certificateId: cert.id,
            certificateNumber: normalizedCertNo,
            message: `Vehicle registration registry entry for ${cert.vehicleRegNumber} points to ${regEntry.certificateNumber} (${regEntry.ownerName}), not ${normalizedCertNo} (${cert.ownerName}).`,
          });
        }
      }
    }

    // 3. Brand identity vs certificate number prefix consistency
    const isSrPrefix = normalizedCertNo.startsWith('SR/');
    const isPsPrefix = normalizedCertNo.startsWith('PS/');
    if (
      (brand === 'scrap_route' && !isSrPrefix) ||
      (brand === 'parivahan' && isSrPrefix) ||
      (!isSrPrefix && !isPsPrefix && normalizedCertNo.length > 0)
    ) {
      integrityMismatches++;
      discrepancies.push({
        severity: 'CRITICAL',
        code: 'BRAND_PREFIX_MISMATCH',
        certificateId: cert.id,
        certificateNumber: normalizedCertNo,
        message: `Brand "${brand}" does not match certificate number prefix "${normalizedCertNo}".`,
      });
    }

    // 4. SHA-256 canonical integrity hash verification (supports both legacy v1 and new v2 hashes)
    if (cert.canonicalHash) {
      const hashCheck = verifyCertificateCanonicalHash(cert);
      if (!hashCheck.valid) {
        integrityMismatches++;
        discrepancies.push({
          severity: 'CRITICAL',
          code: 'SHA256_HASH_MISMATCH',
          certificateId: cert.id,
          certificateNumber: normalizedCertNo,
          message: `SHA-256 canonical hash mismatch on ${normalizedCertNo} (v${cert.version}, hash v${hashCheck.hashVersion}).`,
          details: `Stored=${cert.canonicalHash.slice(0, 16)}..., Recomputed=${hashCheck.recomputedHash.slice(0, 16)}...`,
        });
      }
    }

    // 5. Version history consistency check
    if (cert.version > 1 && (!cert.versionHistory || cert.versionHistory.length === 0)) {
      discrepancies.push({
        severity: 'WARNING',
        code: 'VERSION_HISTORY_MISMATCH',
        certificateId: cert.id,
        certificateNumber: normalizedCertNo,
        message: `Certificate ${normalizedCertNo} is at version ${cert.version} but has an empty versionHistory array.`,
      });
    }

    // 6. Reserved number cross-check (ensures issued numbers are permanently locked)
    if (normalizedCertNo && !reservedCertSet.has(normalizedCertNo)) {
      discrepancies.push({
        severity: 'WARNING',
        code: 'MISSING_RESERVED_CERT_NUMBER',
        certificateId: cert.id,
        certificateNumber: normalizedCertNo,
        message: `Issued certificate number ${normalizedCertNo} is missing from reserved_certificate_numbers.`,
      });
    }
    if (normalizedRegNo && !reservedRegSet.has(normalizedRegNo)) {
      discrepancies.push({
        severity: 'WARNING',
        code: 'MISSING_RESERVED_REG_NUMBER',
        certificateId: cert.id,
        certificateNumber: normalizedCertNo,
        message: `Issued registration number ${normalizedRegNo} is missing from reserved_scrapping_numbers.`,
      });
    }

    // 7. Missing Drive PDF detection (NEVER deletes or modifies database record)
    if (cert.driveSyncStatus === 'FAILED') {
      missingDrivePdfs++;
      discrepancies.push({
        severity: 'WARNING',
        code: 'MISSING_DRIVE_PDF',
        certificateId: cert.id,
        certificateNumber: normalizedCertNo,
        message: `Google Drive PDF copy failed for ${normalizedCertNo}. Authoritative Supabase record is intact and PDF can be regenerated anytime.`,
        details: cert.driveLastError,
      });
    }

    // 8. Missing audit history detection (when audit window contains fewer than 500 entries)
    if (
      auditLogs.length > 0 &&
      auditLogs.length < 500 &&
      !auditCertificateIds.has(cert.id) &&
      !auditCertificateNumbers.has(normalizedCertNo)
    ) {
      discrepancies.push({
        severity: 'WARNING',
        code: 'MISSING_AUDIT_HISTORY',
        certificateId: cert.id,
        certificateNumber: normalizedCertNo,
        message: `No matching audit log entry found for certificate ${normalizedCertNo} (${cert.id}).`,
      });
    }
  }

  for (const r of vehicleRegRecords) {
    const key = normalizeVehicleRegNumber(r.normalizedRegNumber || r.displayRegNumber);
    if (key) uniqueVehicleRegSet.add(key);
  }

  // 9. Compare counts against audit logs & failed issuance tracking
  const failedIssuanceFromAudit = auditLogs.filter(
    (l) => l.action === 'CERTIFICATE_ISSUANCE_FAILED'
  ).length;
  const failedIssuanceFromErrors = systemErrors.filter(
    (e) => e.route.includes('/certificates') && e.method === 'POST'
  ).length;
  const failedIssuanceAttempts = Math.max(failedIssuanceFromAudit, failedIssuanceFromErrors);

  const createdEventsInRecentAudit = auditLogs.filter(
    (l) => l.action === 'CERTIFICATE_CREATED'
  ).length;
  const permanentDeleteEventsInRecentAudit = auditLogs.filter(
    (l) => l.action === 'CERTIFICATE_PERMANENTLY_DELETED'
  ).length;

  // Backup health analysis
  const verifiedBackups = backups.filter((b) => b.verified);
  const latestBackup = backups[0] ?? null;
  const latestVerifiedBackup = verifiedBackups[0] ?? null;
  const backupFailureLogs = auditLogs.filter((l) => l.action === 'BACKUP_FAILED');
  const lastBackupFailure = backupFailureLogs[0] ?? null;

  if (certs.length > 0 && verifiedBackups.length === 0) {
    discrepancies.push({
      severity: 'WARNING',
      code: 'BACKUP_UNVERIFIED_OR_MISSING',
      message: 'No verified database backup snapshot exists yet for the current certificate registry.',
    });
  } else if (latestBackup && !latestBackup.verified) {
    discrepancies.push({
      severity: 'WARNING',
      code: 'BACKUP_UNVERIFIED_OR_MISSING',
      message: `Latest backup snapshot (${latestBackup.id}) is marked unverified. Last verified backup: ${latestVerifiedBackup?.id ?? 'none'}.`,
    });
  }

  if (
    latestVerifiedBackup &&
    latestVerifiedBackup.certificateCount > certs.length + permanentDeleteEventsInRecentAudit
  ) {
    discrepancies.push({
      severity: 'WARNING',
      code: 'COUNT_AUDIT_DISCREPANCY',
      message: `Current certificate count (${certs.length}) is lower than latest verified backup (${latestVerifiedBackup.certificateCount}) beyond recent permanent deletions (${permanentDeleteEventsInRecentAudit}).`,
    });
  }

  const criticalCount = discrepancies.filter((d) => d.severity === 'CRITICAL').length;
  const healthy = probe.ok && criticalCount === 0 && integrityMismatches === 0;

  return {
    auditedAt,
    readOnly: true,
    healthy,
    storageMode: store.mode,
    databaseConnected: probe.ok,
    databaseHost: store.databaseHost,
    databaseSchema: store.databaseSchema,
    counts: {
      totalCertificates: certs.length,
      parivahanCertificates,
      scrapRouteCertificates,
      activeCertificates,
      archivedCertificates,
      cancelledCertificates,
      uniqueVehicleRegNumbers: uniqueVehicleRegSet.size,
      reservedCertNumbers: reserved.certNumbers.length,
      reservedRegNumbers: reserved.regNumbers.length,
      failedIssuanceAttempts,
      modifiedCertificates,
      integrityMismatches,
      duplicateWarnings,
      missingDrivePdfs,
    },
    auditComparison: {
      createdEventsInRecentAudit,
      permanentDeleteEventsInRecentAudit,
      latestBackupCertificateCount: latestVerifiedBackup?.certificateCount ?? null,
      latestBackupId: latestVerifiedBackup?.id ?? null,
    },
    backupHealth: {
      totalBackups: backups.length,
      lastSuccessfulBackupAt: latestVerifiedBackup?.createdAt ?? null,
      lastBackupVerified: Boolean(latestVerifiedBackup?.verified),
      recentBackupFailures: backupFailureLogs.length,
      lastBackupFailureAt: lastBackupFailure?.timestamp ?? null,
      lastBackupFailureMessage: lastBackupFailure?.reason ?? null,
    },
    lastIntegrityAuditAt: auditedAt,
    discrepancies,
    databasePlanNotes: {
      rlsEnabled: true,
      sequentialNumbering: 'postgresql_sequences',
      activeProtectionStrategy:
        'Supabase PostgreSQL with strict Row Level Security (default-deny for anon/authenticated), server-side service_role access only, sequential PostgreSQL sequences inside atomic RPC transactions, plus gzipped SHA-256 backup snapshots & 6-dimension staging restore verification.',
    },
  };
}

/**
 * Restores a backup snapshot into a completely isolated ephemeral staging database,
 * runs a full read-only integrity audit, and compares live vs staging across all 6
 * mandatory dimensions (document counts, certificate numbers, registration numbers,
 * brand identities, integrity hashes, and historical versions) BEFORE any production
 * recovery is permitted. Never modifies production data.
 */
export async function verifyBackupInStaging(
  productionStore: RegistryStore,
  backupId: string
): Promise<StagingRestoreVerificationResult> {
  const verifiedAt = new Date().toISOString();
  const warnings: string[] = [];

  const [downloaded, allBackups, liveCerts, liveVersions] = await Promise.all([
    productionStore.getBackupDownload(backupId),
    productionStore.listBackups(),
    productionStore.getAllCertificates(),
    productionStore.getAllCertificateVersions().catch(() => []),
  ]);

  const meta = allBackups.find((b) => b.id === backupId);
  const computedChecksum = computeSha256(downloaded.payloadJson);
  const checksumValid =
    computedChecksum === downloaded.sha256Checksum &&
    (!meta || meta.sha256Checksum === computedChecksum);

  if (!checksumValid) {
    warnings.push('Backup payload SHA-256 checksum failed verification. Do NOT restore to production.');
  }

  // Restore into a completely isolated separate staging store
  const stagingStore = new StagingMemoryStore();
  const { restoredCount } = stagingStore.importBackupIntoStaging(downloaded.payloadJson);

  // Run full read-only integrity audit inside staging
  const [stagingAudit, stagingCerts, stagingVersions] = await Promise.all([
    runReadOnlyIntegrityAudit(stagingStore),
    stagingStore.getAllCertificates(),
    stagingStore.getAllCertificateVersions(),
  ]);

  // 6-dimension comparison: live vs staging
  const liveByCertNo = new Map(
    liveCerts.map((c) => [c.certificateNumber.trim().toUpperCase(), c])
  );
  const stagingByCertNo = new Map(
    stagingCerts.map((c) => [c.certificateNumber.trim().toUpperCase(), c])
  );

  let missingCertificateNumbersInStaging = 0;
  let extraCertificateNumbersInStaging = 0;
  let brandIdentityMismatches = 0;
  let integrityHashMismatches = 0;

  for (const [certNo, liveCert] of liveByCertNo) {
    const stagingCert = stagingByCertNo.get(certNo);
    if (!stagingCert) {
      missingCertificateNumbersInStaging++;
    } else {
      if (resolveCertificateBrand(liveCert) !== resolveCertificateBrand(stagingCert)) {
        brandIdentityMismatches++;
      }
      if (liveCert.canonicalHash !== stagingCert.canonicalHash) {
        integrityHashMismatches++;
      }
    }
  }
  for (const certNo of stagingByCertNo.keys()) {
    if (!liveByCertNo.has(certNo)) {
      extraCertificateNumbersInStaging++;
    }
  }

  const liveRegSet = new Set(
    liveCerts
      .map((c) => c.normalizedVehicleRegNumber || normalizeVehicleRegNumber(c.vehicleRegNumber))
      .filter(Boolean)
  );
  const stagingRegSet = new Set(
    stagingCerts
      .map((c) => c.normalizedVehicleRegNumber || normalizeVehicleRegNumber(c.vehicleRegNumber))
      .filter(Boolean)
  );

  const liveHistoricalVersionCount =
    liveVersions.length > 0
      ? liveVersions.length
      : liveCerts.reduce((sum, c) => sum + (c.versionHistory?.length ?? 0), 0);
  const stagingHistoricalVersionCount =
    stagingVersions.length > 0
      ? stagingVersions.length
      : stagingCerts.reduce((sum, c) => sum + (c.versionHistory?.length ?? 0), 0);

  const comparisonWithLive: StagingRestoreComparison = {
    documentCountsMatch: liveCerts.length === stagingCerts.length,
    liveDocumentCount: liveCerts.length,
    stagingDocumentCount: stagingCerts.length,
    certificateNumbersMatch:
      missingCertificateNumbersInStaging === 0 && extraCertificateNumbersInStaging === 0,
    missingCertificateNumbersInStaging,
    extraCertificateNumbersInStaging,
    registrationNumbersMatch: liveRegSet.size === stagingRegSet.size,
    liveUniqueRegistrationCount: liveRegSet.size,
    stagingUniqueRegistrationCount: stagingRegSet.size,
    brandIdentitiesMatch: brandIdentityMismatches === 0,
    brandIdentityMismatches,
    integrityHashesMatch: integrityHashMismatches === 0,
    integrityHashMismatches,
    historicalVersionsMatch: liveHistoricalVersionCount === stagingHistoricalVersionCount,
    liveHistoricalVersionCount,
    stagingHistoricalVersionCount,
  };

  if (meta && restoredCount !== meta.certificateCount) {
    warnings.push(
      `Restored staging count (${restoredCount}) differs from snapshot metadata count (${meta.certificateCount}).`
    );
  }
  if (stagingAudit.counts.integrityMismatches > 0) {
    warnings.push(
      `Staging integrity audit detected ${stagingAudit.counts.integrityMismatches} integrity mismatch(es).`
    );
  }
  if (brandIdentityMismatches > 0) {
    warnings.push(
      `Staging comparison detected ${brandIdentityMismatches} brand identity mismatch(es) against live records.`
    );
  }
  if (missingCertificateNumbersInStaging > 0) {
    warnings.push(
      `${missingCertificateNumbersInStaging} certificate number(s) exist in live Supabase PostgreSQL that were issued after this backup snapshot.`
    );
  }

  // Filter out the expected "no backups inside fresh staging store" warning
  const relevantDiscrepancies = stagingAudit.discrepancies.filter(
    (d) => d.code !== 'BACKUP_UNVERIFIED_OR_MISSING'
  );
  const criticalDiscrepancies = relevantDiscrepancies.filter((d) => d.severity === 'CRITICAL');
  const stagingIntegrityHealthy =
    criticalDiscrepancies.length === 0 && stagingAudit.counts.integrityMismatches === 0;
  const safeForProductionRecovery = checksumValid && stagingIntegrityHealthy;

  return {
    backupId,
    verifiedAt,
    stagingEnvironment: 'isolated_ephemeral_staging_store',
    checksumValid,
    stagingRestoredCount: restoredCount,
    stagingParivahanCount: stagingAudit.counts.parivahanCertificates,
    stagingScrapRouteCount: stagingAudit.counts.scrapRouteCertificates,
    stagingActiveCount: stagingAudit.counts.activeCertificates,
    stagingArchivedCount: stagingAudit.counts.archivedCertificates,
    stagingReservedCertCount: stagingAudit.counts.reservedCertNumbers,
    stagingUniqueVehicleRegCount: stagingAudit.counts.uniqueVehicleRegNumbers,
    stagingHistoricalVersionCount,
    stagingIntegrityHealthy,
    stagingIntegrityMismatches: stagingAudit.counts.integrityMismatches,
    comparisonWithLive,
    safeForProductionRecovery,
    warnings,
    discrepancies: relevantDiscrepancies,
  };
}
