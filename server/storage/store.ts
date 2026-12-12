import fs from 'node:fs/promises';
import path from 'node:path';
import crypto from 'node:crypto';
import { SECURITY_POLICY } from '../config/security.ts';
import type {
  AuditEventType,
  AuditLogRecord,
  AuditOutcome,
  AuthDatabase,
  RuntimeSecuritySettings,
  SandboxEmailRecord,
  SessionRecord,
  UserRecord,
} from '../types/auth.types.ts';

const DATA_DIR = path.resolve(process.cwd(), 'data');
const DB_FILE = path.resolve(DATA_DIR, 'auth-db.json');

if (!DB_FILE.startsWith(DATA_DIR + path.sep)) {
  throw new Error('Invalid database file path confinement');
}

const DEFAULT_SETTINGS: RuntimeSecuritySettings = {
  maxFailedAttempts: SECURITY_POLICY.lockout.maxFailedAttempts,
  lockoutDurationMinutes: SECURITY_POLICY.lockout.lockoutDurationMs / 60_000,
};

const EMPTY_DB: AuthDatabase = {
  users: [],
  sessions: [],
  auditLogs: [],
  sandboxEmails: [],
  settings: { ...DEFAULT_SETTINGS },
};

let writeQueue: Promise<void> = Promise.resolve();

async function ensureDataDir(): Promise<void> {
  await fs.mkdir(DATA_DIR, { recursive: true });
}

export async function readDatabase(): Promise<AuthDatabase> {
  await ensureDataDir();
  try {
    const raw = await fs.readFile(DB_FILE, 'utf8');
    const parsed = JSON.parse(raw) as Partial<AuthDatabase>;
    const rawSettings = parsed.settings;
    return {
      users: Array.isArray(parsed.users) ? parsed.users : [],
      sessions: Array.isArray(parsed.sessions) ? parsed.sessions : [],
      auditLogs: Array.isArray(parsed.auditLogs) ? parsed.auditLogs : [],
      sandboxEmails: Array.isArray(parsed.sandboxEmails) ? parsed.sandboxEmails : [],
      settings: {
        maxFailedAttempts:
          typeof rawSettings?.maxFailedAttempts === 'number' && rawSettings.maxFailedAttempts >= 2
            ? rawSettings.maxFailedAttempts
            : DEFAULT_SETTINGS.maxFailedAttempts,
        lockoutDurationMinutes:
          typeof rawSettings?.lockoutDurationMinutes === 'number' &&
          rawSettings.lockoutDurationMinutes >= 1
            ? rawSettings.lockoutDurationMinutes
            : DEFAULT_SETTINGS.lockoutDurationMinutes,
        adminPasscodeHash:
          typeof rawSettings?.adminPasscodeHash === 'string' &&
          rawSettings.adminPasscodeHash.startsWith('scrypt$')
            ? rawSettings.adminPasscodeHash
            : null,
      },
    };
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === 'ENOENT') {
      return structuredClone(EMPTY_DB);
    }
    throw err;
  }
}

export async function mutateDatabase<T>(
  mutator: (db: AuthDatabase) => Promise<T> | T
): Promise<T> {
  const task = writeQueue.then(async () => {
    const db = await readDatabase();
    const result = await mutator(db);
    await ensureDataDir();

    const tempFile = path.resolve(DATA_DIR, `auth-db.${crypto.randomUUID()}.tmp`);
    if (!tempFile.startsWith(DATA_DIR + path.sep)) {
      throw new Error('Invalid temp file path');
    }

    await fs.writeFile(tempFile, JSON.stringify(db, null, 2), { encoding: 'utf8', mode: 0o600 });
    await fs.rename(tempFile, DB_FILE);
    return result;
  });

  writeQueue = task.then(
    () => undefined,
    () => undefined
  );

  return task;
}

export function appendAuditLog(
  db: AuthDatabase,
  entry: {
    userId: string | null;
    email: string;
    eventType: AuditEventType;
    outcome: AuditOutcome;
    details: string;
    ipAddress: string;
    userAgent: string;
  }
): AuditLogRecord {
  const record: AuditLogRecord = {
    id: crypto.randomUUID(),
    ...entry,
    timestamp: Date.now(),
  };
  db.auditLogs.unshift(record);
  if (db.auditLogs.length > 500) {
    db.auditLogs.length = 500;
  }
  return record;
}

export function appendSandboxEmail(
  db: AuthDatabase,
  entry: {
    toEmail: string;
    subject: string;
    code: string;
    expiresAt: number;
  }
): SandboxEmailRecord {
  const record: SandboxEmailRecord = {
    id: crypto.randomUUID(),
    ...entry,
    sentAt: Date.now(),
  };
  db.sandboxEmails.unshift(record);
  if (db.sandboxEmails.length > 25) {
    db.sandboxEmails.length = 25;
  }
  return record;
}

export function ensureUserVault(user: UserRecord) {
  if (!user.vault) {
    user.vault = {
      displayName: user.fullName,
      vaultTitle: user.role === 'admin' ? 'Vault Commander' : 'Vault Member',
      bio: 'Protected by SentinelAuth multifactor authentication.',
      points: 100,
      highScore: 0,
      gamesPlayed: 0,
      lastPlayedAt: null,
    };
  }
  return user.vault;
}

export function sanitizeUser(user: UserRecord) {
  const vault = ensureUserVault(user);
  return {
    id: user.id,
    email: user.email,
    fullName: user.fullName,
    role: user.role,
    createdAt: user.createdAt,
    updatedAt: user.updatedAt,
    mfa: {
      totpEnabled: user.mfa.totpEnabled,
      emailOtpEnabled: user.mfa.emailOtpEnabled,
      backupCodesRemaining: user.mfa.backupCodeHashes.length,
      mfaConfigured: user.mfa.totpEnabled || user.mfa.emailOtpEnabled,
    },
    vault: {
      displayName: vault.displayName,
      vaultTitle: vault.vaultTitle,
      bio: vault.bio,
      points: vault.points,
      highScore: vault.highScore,
      gamesPlayed: vault.gamesPlayed,
      lastPlayedAt: vault.lastPlayedAt,
    },
  };
}

export function sanitizeSession(session: SessionRecord, currentSessionId?: string) {
  return {
    id: session.id,
    mfaVerified: session.mfaVerified,
    verifiedMethod: session.verifiedMethod,
    ipAddress: session.ipAddress,
    deviceLabel: session.deviceLabel,
    createdAt: session.createdAt,
    lastActiveAt: session.lastActiveAt,
    expiresAt: session.expiresAt,
    revokedAt: session.revokedAt,
    isCurrent: session.id === currentSessionId,
  };
}
