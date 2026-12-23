import fs from 'node:fs';
import path from 'node:path';
import dotenv from 'dotenv';
import { getStore } from '../src/server/store.js';
import { runReadOnlyIntegrityAudit } from '../src/server/integrity.js';

dotenv.config();

async function main(): Promise<void> {
  const requireSupabase = process.argv.includes('--require-supabase');
  const rootDir = process.cwd();

  // 1. Verify Supabase SQL migration enforces RLS default-deny
  const migrationPath = path.join(rootDir, 'supabase', 'migrations', '001_initial_schema.sql');
  if (!fs.existsSync(migrationPath)) {
    console.error('[FAIL] supabase/migrations/001_initial_schema.sql file is missing.');
    process.exit(1);
  }
  const sqlText = fs.readFileSync(migrationPath, 'utf8');
  if (!/ENABLE\s+ROW\s+LEVEL\s+SECURITY/i.test(sqlText) || !/REVOKE\s+ALL[\s\S]*anon[\s\S]*authenticated/i.test(sqlText)) {
    console.error('[FAIL] Migration must enable RLS and revoke access from anon/authenticated roles.');
    process.exit(1);
  }
  console.log('✓ supabase/migrations/001_initial_schema.sql RLS default-deny lock verified.');

  // 2. Check environment configuration (strictly secret-free presence check)
  const hasUrl = Boolean(process.env.SUPABASE_URL?.trim());
  const hasServiceRoleKey = Boolean(process.env.SUPABASE_SERVICE_ROLE_KEY?.trim());
  const hasSchema = Boolean(process.env.SUPABASE_DB_SCHEMA?.trim());
  const hasSessionSecret = Boolean(process.env.ADMIN_SESSION_SECRET?.trim());
  const hasScrapRoutePin = Boolean(process.env.SCRAP_ROUTE_PIN?.trim());
  const hasCronSecret = Boolean(process.env.CRON_SECRET?.trim());

  console.log('\n=== SECRET-FREE ENVIRONMENT INVENTORY ===');
  console.log(`SUPABASE_URL:               ${hasUrl ? 'CONFIGURED' : 'MISSING'}`);
  console.log(`SUPABASE_SERVICE_ROLE_KEY:  ${hasServiceRoleKey ? 'CONFIGURED' : 'MISSING'}`);
  console.log(`SUPABASE_DB_SCHEMA:         ${hasSchema ? process.env.SUPABASE_DB_SCHEMA?.trim() : 'public (default)'}`);
  console.log(`ADMIN_SESSION_SECRET:       ${hasSessionSecret ? 'CONFIGURED' : 'MISSING'}`);
  console.log(`SCRAP_ROUTE_PIN:            ${hasScrapRoutePin ? 'CONFIGURED' : 'MISSING'}`);
  console.log(`CRON_SECRET:                ${hasCronSecret ? 'CONFIGURED' : 'MISSING'}`);

  if (!hasUrl || !hasServiceRoleKey) {
    console.log(
      '\nℹ Supabase production credentials are not configured in this shell environment (SUPABASE_URL / SUPABASE_SERVICE_ROLE_KEY).'
    );
    console.log(
      '  No database was modified. Run `npm run audit:db -- --require-supabase` with production env vars loaded to audit live Supabase counts and integrity.'
    );
    if (requireSupabase) {
      console.error('[FAIL] --require-supabase was specified, but Supabase credentials are missing.');
      process.exit(1);
    }
    return;
  }

  // 3. Strictly READ-ONLY connection & integrity audit
  const store = getStore();
  if (store.mode !== 'supabase') {
    console.error(`[FAIL] Expected store.mode="supabase", received "${store.mode}".`);
    process.exit(1);
  }

  const report = await runReadOnlyIntegrityAudit(store);

  console.log('\n=== READ-ONLY PRODUCTION SUPABASE INTEGRITY AUDIT ===');
  console.log(`Audited At:                 ${report.auditedAt}`);
  console.log(`Supabase Host / Schema:     ${report.databaseHost} / ${report.databaseSchema}`);
  console.log(`Database Connected:         ${report.databaseConnected}`);
  console.log(`Total Certificates:         ${report.counts.totalCertificates}`);
  console.log(`  - Parivahan Scrappers:    ${report.counts.parivahanCertificates}`);
  console.log(`  - Scrap Route:            ${report.counts.scrapRouteCertificates}`);
  console.log(`  - Active:                 ${report.counts.activeCertificates}`);
  console.log(`  - Archived (Soft-Del):    ${report.counts.archivedCertificates}`);
  console.log(`  - Cancelled:              ${report.counts.cancelledCertificates}`);
  console.log(`Unique Vehicle Reg Numbers: ${report.counts.uniqueVehicleRegNumbers}`);
  console.log(`Reserved Cert / Reg Pools:  ${report.counts.reservedCertNumbers} / ${report.counts.reservedRegNumbers}`);
  console.log(`Modified Certificates:      ${report.counts.modifiedCertificates}`);
  console.log(`Failed Issuance Attempts:   ${report.counts.failedIssuanceAttempts}`);
  console.log(`Integrity Mismatches:       ${report.counts.integrityMismatches}`);
  console.log(`Duplicate Warnings:         ${report.counts.duplicateWarnings}`);
  console.log(`Missing/Failed Drive PDFs:  ${report.counts.missingDrivePdfs}`);
  console.log(`Verified Backups Total:     ${report.backupHealth.totalBackups}`);
  console.log(`Last Successful Backup:     ${report.backupHealth.lastSuccessfulBackupAt ?? 'None'}`);
  console.log(`Recent Backup Failures:     ${report.backupHealth.recentBackupFailures}`);
  console.log(`Overall Integrity Status:   ${report.healthy ? 'HEALTHY' : 'DISCREPANCIES DETECTED'}`);

  if (report.discrepancies.length > 0) {
    console.log('\nDiscrepancies (Read-Only Report — Zero Records Modified):');
    for (const d of report.discrepancies) {
      console.log(
        `  - [${d.severity}] ${d.code}${d.certificateNumber ? ` (${d.certificateNumber})` : ''}: ${d.message}`
      );
    }
  }

  if (!report.databaseConnected || !report.healthy) {
    console.error('\n[FAIL] Database audit detected connectivity failure or critical integrity discrepancies.');
    process.exit(1);
  }

  console.log('\n✓ Read-only Supabase PostgreSQL audit PASSED with 0 critical discrepancies and 0 writes.\n');
}

main().catch((err) => {
  console.error('[FAIL] Read-only database audit failed:', err instanceof Error ? err.message : String(err));
  process.exit(1);
});
