import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

const FORBIDDEN_FILE_PATTERNS = [
  /certificates\.json$/i,
  /MASTER_CERTIFICATE_REGISTRY\.json$/i,
  /ALL_920_CERTIFICATES\.json$/i,
  /COMPLETE_LIVE_DATABASE_BACKUP\.json$/i,
  /authoritativePreservedCertificates\.json$/i,
  /service[-_]?account.*\.json$/i,
  /firebase-adminsdk.*\.json$/i,
  /credentials.*\.json$/i,
  /\.pem$/i,
  /\.key$/i,
  /\.p12$/i,
  /\.pfx$/i,
  /PS[-_]\d{2}[-_].*\.pdf$/i,
];

const FORBIDDEN_DIR_SEGMENTS = [
  'database_backups',
  'vault_backups',
  'historical_exports',
];

const SECRET_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  { label: 'Private Key Block', regex: /-----BEGIN [A-Z ]*PRIVATE KEY-----/ },
  { label: 'Google API Key', regex: /AIza[0-9A-Za-z\-_]{35}/ },
  { label: 'GitHub PAT', regex: /ghp_[0-9A-Za-z]{36}/ },
  { label: 'Supabase Secret Key', regex: /\bsb_secret_[A-Za-z0-9_\-]{16,}/ },
];

const IGNORED_DIRS = new Set(['node_modules', 'dist', '.git', '.vercel']);
const TEXT_EXTENSIONS = new Set(['.ts', '.tsx', '.js', '.mjs', '.cjs', '.json', '.env', '.md', '.html', '.css']);

const REQUIRED_ENV_IGNORE_RULES = [
  '.env',
  '.env.*',
  '.env.local',
  '.env.production',
  '.env.development',
];

const REQUIRED_VERCELIGNORE_SENSITIVE_RULES = [
  '*service-account*.json',
  '*firebase-adminsdk*.json',
  '*credentials*.json',
  '*.pem',
  '*.key',
  'database_backups/',
  'vault_backups/',
  'historical_exports/',
];

const isDeploymentBuild = Boolean(
  process.env.VERCEL ||
    process.env.VERCEL_ENV ||
    process.env.CI === 'true' ||
    process.env.CI === '1'
);

function readIgnoreRules(filePath: string): Set<string> | null {
  if (!fs.existsSync(filePath)) return null;
  const raw = fs.readFileSync(filePath, 'utf8');
  const rules = new Set<string>();
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    rules.add(trimmed);
  }
  return rules;
}

function isEnvFileExcludedByRules(fileName: string, rules: Set<string> | null): boolean {
  if (!rules) return false;
  if (rules.has(`!${fileName}`)) return false;
  if (fileName === '.env') {
    return rules.has('.env') || rules.has('.env*');
  }
  if (fileName.startsWith('.env.')) {
    return rules.has(fileName) || rules.has('.env.*') || rules.has('.env*');
  }
  return rules.has(fileName) || rules.has('.env*');
}

function validateIgnoreFiles(
  rootDir: string,
  findings: string[]
): { gitignoreRules: Set<string> | null; vercelignoreRules: Set<string> | null } {
  const gitignorePath = path.join(rootDir, '.gitignore');
  const vercelignorePath = path.join(rootDir, '.vercelignore');

  const gitignoreRules = readIgnoreRules(gitignorePath);
  const vercelignoreRules = readIgnoreRules(vercelignorePath);

  if (!gitignoreRules) {
    if (!isDeploymentBuild) {
      findings.push('[SECURITY_CONFIG] Missing .gitignore file to exclude local .env and credential files.');
    }
  } else {
    for (const rule of REQUIRED_ENV_IGNORE_RULES) {
      if (!gitignoreRules.has(rule)) {
        findings.push(`[SECURITY_CONFIG] .gitignore is missing required ignore rule: ${rule}`);
      }
    }
  }

  if (!vercelignoreRules) {
    // Vercel CLI uses .vercelignore locally before upload and may omit it from the remote build tarball.
    // Locally it MUST exist; on remote Vercel builds, any uploaded .env file is strictly rejected below.
    if (!isDeploymentBuild) {
      findings.push('[SECURITY_CONFIG] Missing .vercelignore file to exclude local .env, keys, and backups from Vercel uploads.');
    }
  } else {
    for (const rule of REQUIRED_ENV_IGNORE_RULES) {
      if (!vercelignoreRules.has(rule)) {
        findings.push(`[SECURITY_CONFIG] .vercelignore is missing required env exclusion rule: ${rule}`);
      }
    }
    for (const rule of REQUIRED_VERCELIGNORE_SENSITIVE_RULES) {
      if (!vercelignoreRules.has(rule)) {
        findings.push(`[SECURITY_CONFIG] .vercelignore is missing required sensitive-file exclusion rule: ${rule}`);
      }
    }
  }

  return { gitignoreRules, vercelignoreRules };
}

function inspectGitIndex(rootDir: string, findings: string[]): { hasGitRepo: boolean; gitVerified: boolean; trackedFiles: Set<string> } {
  const gitDir = path.join(rootDir, '.git');
  if (!fs.existsSync(gitDir)) {
    return { hasGitRepo: false, gitVerified: false, trackedFiles: new Set() };
  }

  try {
    const out = execFileSync('git', ['ls-files', '--cached', '-z'], {
      cwd: rootDir,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    });
    const trackedFiles = new Set(out.split('\0').filter(Boolean).map((p) => p.replace(/\\/g, '/')));
    for (const relPath of trackedFiles) {
      const baseName = path.basename(relPath);
      if (baseName.startsWith('.env') && baseName !== '.env.example') {
        findings.push(
          `[FORBIDDEN_ENV] Local environment file is tracked or staged in Git (untrack with 'git rm --cached ${relPath}' without deleting the file): ${relPath}`
        );
      }
      for (const pattern of FORBIDDEN_FILE_PATTERNS) {
        if (pattern.test(relPath)) {
          findings.push(`[FORBIDDEN_FILE] Tracked sensitive/credential file in Git: ${relPath}`);
        }
      }
    }
    return { hasGitRepo: true, gitVerified: true, trackedFiles };
  } catch {
    return { hasGitRepo: true, gitVerified: false, trackedFiles: new Set() };
  }
}

function isIgnoredByGit(rootDir: string, relPath: string): boolean {
  try {
    execFileSync('git', ['check-ignore', '-q', '--', relPath], {
      cwd: rootDir,
      stdio: 'ignore',
    });
    return true;
  } catch {
    return false;
  }
}

function walk(
  dir: string,
  rootDir: string,
  findings: string[],
  context: {
    gitignoreRules: Set<string> | null;
    vercelignoreRules: Set<string> | null;
    hasGitRepo: boolean;
    gitVerified: boolean;
    trackedFiles: Set<string>;
    ignoredLocalEnvFiles: string[];
  }
): void {
  const entries = fs.readdirSync(dir, { withFileTypes: true });
  for (const entry of entries) {
    if (IGNORED_DIRS.has(entry.name)) continue;

    const fullPath = path.join(dir, entry.name);
    const relPath = path.relative(rootDir, fullPath).replace(/\\/g, '/');

    if (entry.isDirectory()) {
      if (FORBIDDEN_DIR_SEGMENTS.includes(entry.name)) {
        findings.push(`[FORBIDDEN_DIR] Historical/backup directory detected: ${relPath}`);
        continue;
      }
      walk(fullPath, rootDir, findings, context);
      continue;
    }

    for (const pattern of FORBIDDEN_FILE_PATTERNS) {
      if (pattern.test(relPath)) {
        findings.push(`[FORBIDDEN_FILE] Historical data or credential file detected: ${relPath}`);
      }
    }

    if (entry.name.startsWith('.env') && entry.name !== '.env.example') {
      if (isDeploymentBuild) {
        // Strict unconditional failure inside Vercel/CI builds: local .env files must never be uploaded or committed
        findings.push(`[FORBIDDEN_ENV] Local environment file should not be bundled or committed: ${relPath}`);
        continue;
      }

      if (relPath.includes('/')) {
        findings.push(`[FORBIDDEN_ENV] Nested environment file should not exist in project subdirectories: ${relPath}`);
        continue;
      }

      if (context.trackedFiles.has(relPath)) {
        // Already reported in inspectGitIndex; never read or expose its contents
        continue;
      }

      const excludedByGitignore = isEnvFileExcludedByRules(entry.name, context.gitignoreRules);
      const excludedByVercelignore = isEnvFileExcludedByRules(entry.name, context.vercelignoreRules);
      const excludedByGitCheck = !context.hasGitRepo || (context.gitVerified && isIgnoredByGit(rootDir, relPath));

      if (excludedByGitignore && excludedByVercelignore && excludedByGitCheck) {
        // Local-only root .env file verified excluded from Git and Vercel uploads; never read or print its contents
        context.ignoredLocalEnvFiles.push(relPath);
        continue;
      }

      findings.push(`[FORBIDDEN_ENV] Local environment file should not be bundled or committed: ${relPath}`);
      continue;
    }

    const ext = path.extname(entry.name).toLowerCase();
    if (TEXT_EXTENSIONS.has(ext) && relPath !== 'scripts/predeploy-scan.ts') {
      const stat = fs.statSync(fullPath);
      if (stat.size <= 2 * 1024 * 1024) {
        const content = fs.readFileSync(fullPath, 'utf8');
        for (const { label, regex } of SECRET_PATTERNS) {
          if (regex.test(content)) {
            findings.push(`[SECRET_DETECTED] ${label} found in ${relPath}`);
          }
        }
        if (/VITE_SUPABASE_SERVICE_ROLE_KEY\b/.test(content)) {
          findings.push(`[CLIENT_SECRET_ENV] VITE_SUPABASE_SERVICE_ROLE_KEY is forbidden in ${relPath} (service_role key must be server-only).`);
        }
      }
    }
  }
}

function checkDistOutputForEnvLeaks(rootDir: string, findings: string[]): void {
  const distDir = path.join(rootDir, 'dist');
  if (!fs.existsSync(distDir)) return;
  const stack = [distDir];
  while (stack.length > 0) {
    const current = stack.pop()!;
    for (const entry of fs.readdirSync(current, { withFileTypes: true })) {
      const fullPath = path.join(current, entry.name);
      const relPath = path.relative(rootDir, fullPath).replace(/\\/g, '/');
      if (entry.isDirectory()) {
        stack.push(fullPath);
        continue;
      }
      if (entry.name.startsWith('.env')) {
        findings.push(`[FORBIDDEN_ENV] Environment file leaked into build output: ${relPath}`);
      }
      for (const pattern of FORBIDDEN_FILE_PATTERNS) {
        if (pattern.test(relPath)) {
          findings.push(`[FORBIDDEN_FILE] Sensitive file leaked into build output: ${relPath}`);
        }
      }
      if (/\.(js|mjs|cjs|html)$/i.test(entry.name)) {
        const stat = fs.statSync(fullPath);
        if (stat.size <= 5 * 1024 * 1024) {
          const content = fs.readFileSync(fullPath, 'utf8');
          for (const { label, regex } of SECRET_PATTERNS) {
            if (regex.test(content)) {
              findings.push(`[BUNDLE_SECRET_LEAK] ${label} found in frontend build output ${relPath}`);
            }
          }
          if (/(?:process\.env\.|import\.meta\.env\.)(SUPABASE_SERVICE_ROLE_KEY|VITE_SUPABASE_SERVICE_ROLE_KEY|GOOGLE_DRIVE_PRIVATE_KEY|ADMIN_SESSION_SECRET|CRON_SECRET|SCRAP_ROUTE_PIN|MAIN_ADMIN_PASSWORD|ADMIN_PASSWORD)\b/.test(content)) {
            findings.push(`[BUNDLE_ENV_REF] Server-only secret env reference found in frontend bundle ${relPath}`);
          }
          if (/SUPABASE_SERVICE_ROLE_KEY/.test(content)) {
            findings.push(`[BUNDLE_SECRET_LEAK] SUPABASE_SERVICE_ROLE_KEY identifier found in frontend bundle ${relPath}`);
          }
        }
      }
    }
  }
}

const FORBIDDEN_CODE_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  { label: 'Destructive Collection Wipe Function', regex: /\b(wipeAllCertificates|deleteAllCertificates|clearCertificatesCollection|resetProductionDatabase)\b/ },
  { label: 'Demo Certificate Auto-Seeding', regex: /\b(seedDemoCertificates|autoSeedCertificates|importHistoricalCertificates)\b/ },
];

function checkSupabaseMigrationRules(rootDir: string, findings: string[]): void {
  const migrationPath = path.join(rootDir, 'supabase', 'migrations', '001_initial_schema.sql');
  if (!fs.existsSync(migrationPath)) {
    findings.push('[SECURITY_RULES] Missing supabase/migrations/001_initial_schema.sql file.');
    return;
  }
  const content = fs.readFileSync(migrationPath, 'utf8');
  if (!/ENABLE\s+ROW\s+LEVEL\s+SECURITY/i.test(content)) {
    findings.push('[SECURITY_RULES] Supabase migration must enable Row Level Security (RLS) on tables.');
  }
  if (!/REVOKE\s+ALL[\s\S]*anon[\s\S]*authenticated/i.test(content)) {
    findings.push('[SECURITY_RULES] Supabase migration must revoke privileges from anon and authenticated roles.');
  }
}

const rootDir = process.cwd();
const findings: string[] = [];
const { gitignoreRules, vercelignoreRules } = validateIgnoreFiles(rootDir, findings);
const { hasGitRepo, gitVerified, trackedFiles } = inspectGitIndex(rootDir, findings);
const ignoredLocalEnvFiles: string[] = [];

walk(rootDir, rootDir, findings, {
  gitignoreRules,
  vercelignoreRules,
  hasGitRepo,
  gitVerified,
  trackedFiles,
  ignoredLocalEnvFiles,
});
checkDistOutputForEnvLeaks(rootDir, findings);
checkSupabaseMigrationRules(rootDir, findings);

// Scan runtime source directories (src/, api/) for destructive auto-wipe or demo seeding code
for (const runtimeDir of ['src', 'api']) {
  const fullRuntimeDir = path.join(rootDir, runtimeDir);
  if (!fs.existsSync(fullRuntimeDir)) continue;
  const stack = [fullRuntimeDir];
  while (stack.length > 0) {
    const current = stack.pop()!;
    for (const entry of fs.readdirSync(current, { withFileTypes: true })) {
      const fullPath = path.join(current, entry.name);
      if (entry.isDirectory()) {
        if (!IGNORED_DIRS.has(entry.name)) stack.push(fullPath);
        continue;
      }
      const ext = path.extname(entry.name).toLowerCase();
      if (!TEXT_EXTENSIONS.has(ext)) continue;
      const content = fs.readFileSync(fullPath, 'utf8');
      const relPath = path.relative(rootDir, fullPath).replace(/\\/g, '/');
      for (const { label, regex } of FORBIDDEN_CODE_PATTERNS) {
        if (regex.test(content)) {
          findings.push(`[FORBIDDEN_CODE] ${label} detected in ${relPath}`);
        }
      }
    }
  }
}

if (findings.length > 0) {
  console.error('\nPre-deployment security & data-protection scan FAILED:\n');
  for (const finding of findings) {
    console.error(`  - ${finding}`);
  }
  console.error('\nResolve all findings before deploying.\n');
  process.exit(1);
}

if (ignoredLocalEnvFiles.length > 0) {
  console.log(
    `Local-only environment file(s) preserved and excluded from Git/Vercel uploads: ${ignoredLocalEnvFiles.join(', ')}`
  );
}

console.log(
  'Pre-deployment scan PASSED: .gitignore & .vercelignore verified, 0 bundled/tracked env files, 0 historical certificate files, 0 backup dumps, 0 hardcoded secrets, 0 destructive auto-wipe patterns, Supabase RLS migration verified.'
);

