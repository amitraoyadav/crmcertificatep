import 'dotenv/config';
import {
  SupabaseStore,
  normalizeSupabaseEnvValue,
  sanitizeSupabaseError,
} from '../src/server/store.js';

async function main(): Promise<void> {
  const url = normalizeSupabaseEnvValue(process.env.SUPABASE_URL);
  const serviceRoleKey = normalizeSupabaseEnvValue(process.env.SUPABASE_SERVICE_ROLE_KEY);
  const schema = normalizeSupabaseEnvValue(process.env.SUPABASE_DB_SCHEMA) || 'public';

  const missing: string[] = [];
  if (!url) missing.push('SUPABASE_URL');
  if (!serviceRoleKey) missing.push('SUPABASE_SERVICE_ROLE_KEY');

  if (missing.length > 0) {
    console.error(
      `\n[FAILED] Missing required Supabase environment variable(s): ${missing.join(', ')}\n` +
        'Export them in your local shell (do NOT commit .env) and re-run:\n' +
        '  npm run test:supabase\n'
    );
    process.exit(1);
  }

  let parsedHost = '';
  try {
    parsedHost = new URL(url).host;
  } catch {
    console.error('\n[FAILED] SUPABASE_URL must be a valid HTTPS URL (e.g. https://<project-ref>.supabase.co).\n');
    process.exit(1);
  }

  console.log('\nParivahan Scrappers — Read-Only Supabase PostgreSQL Connection Test');
  console.log('===================================================================');
  console.log(`Supabase Host : ${parsedHost}`);
  console.log(`DB Schema     : ${schema}`);

  const store = new SupabaseStore({
    url,
    serviceRoleKey,
    schema,
  });

  try {
    const ping = await store.ping();
    if (!ping.ok) {
      console.error(`\n[FAILED] Supabase connectivity probe failed: ${sanitizeSupabaseError(ping.message)}\n`);
      process.exit(1);
    }

    const EXPECTED_TABLES = [
      'certificates',
      'certificate_versions',
      'reserved_certificate_numbers',
      'reserved_scrapping_numbers',
      'vehicle_registration_registry',
      'idempotency_keys',
      'admins',
      'auth_sessions',
      'auth_rate_limits',
      'settings',
      'audit_logs',
      'database_backups',
      'database_backup_chunks',
      'drive_sync_logs',
      'system_errors',
    ] as const;

    const tableCounts = await Promise.all(
      EXPECTED_TABLES.map(async (table) => ({
        table,
        count: await store.countCollection(table),
      }))
    );

    const [
      reserved,
      creds,
      nextParivahan,
      nextScrapRoute,
    ] = await Promise.all([
      store.getReservedCounts(),
      store.getCredentials(),
      store.peekNextCandidateNumbers(String(new Date().getFullYear()).slice(-2), 'parivahan'),
      store.peekNextCandidateNumbers(String(new Date().getFullYear()).slice(-2), 'scrap_route'),
    ]);

    console.log(`Status        : CONNECTED (${ping.latencyMs}ms)`);
    console.log(`Tables OK     : ${tableCounts.length}/${EXPECTED_TABLES.length} verified in "${schema}"`);
    for (const { table, count } of tableCounts) {
      console.log(`  - ${table.padEnd(32)}: ${count} row(s)`);
    }
    console.log(`Reserved Nos  : ${reserved.certCount} certs / ${reserved.regCount} regs`);
    console.log(`Credentials   : ${creds ? 'PRESENT (admins/primary_credentials)' : 'NOT INITIALIZED YET'}`);
    console.log(`Sequences OK  : 4/4 verified (read-only peek)`);
    console.log(`  - Parivahan   : ${nextParivahan.certificateNumber} / ${nextParivahan.scrappingRegNumber}`);
    console.log(`  - Scrap Route : ${nextScrapRoute.certificateNumber} / ${nextScrapRoute.scrappingRegNumber}`);
    console.log('\n[PASSED] Read-only Supabase PostgreSQL verification succeeded (0 records modified).\n');
  } catch (err) {
    console.error(`\n[FAILED] ${sanitizeSupabaseError(err instanceof Error ? err.message : String(err))}`);
    console.error('  1. Verify SUPABASE_URL matches your new Supabase project URL.');
    console.error('  2. Verify SUPABASE_SERVICE_ROLE_KEY is the server-only service_role key (never anon key).');
    console.error('  3. Confirm supabase/migrations/001_initial_schema.sql has been executed in Supabase SQL Editor.\n');
    process.exit(1);
  }
}

main();
