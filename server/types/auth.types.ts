export type UserRole = 'admin' | 'member';

export type MfaMethod = 'totp' | 'email_otp' | 'backup_code';

export type AuditEventType =
  | 'USER_REGISTERED'
  | 'LOGIN_SUCCESS'
  | 'LOGIN_FAILED'
  | 'ACCOUNT_LOCKED'
  | 'ACCOUNT_UNLOCKED'
  | 'MFA_CHALLENGE_ISSUED'
  | 'MFA_VERIFIED'
  | 'MFA_FAILED'
  | 'TOTP_ENROLLED'
  | 'TOTP_DISABLED'
  | 'EMAIL_MFA_ENABLED'
  | 'EMAIL_MFA_DISABLED'
  | 'EMAIL_OTP_DISPATCHED'
  | 'BACKUP_CODE_USED'
  | 'BACKUP_CODES_REGENERATED'
  | 'PASSWORD_CHANGED'
  | 'POLICY_UPDATED'
  | 'SESSION_CREATED'
  | 'SESSION_REVOKED'
  | 'SESSIONS_REVOKED_ALL'
  | 'VAULT_PROFILE_UPDATED'
  | 'VAULT_GAME_SCORED'
  | 'ADMIN_PASSCODE_CONFIGURED'
  | 'ADMIN_PASSCODE_FAILED'
  | 'LOGOUT';

export type AuditOutcome = 'success' | 'warning' | 'failure' | 'blocked';

export interface VaultProfile {
  displayName: string;
  vaultTitle: string;
  bio: string;
  points: number;
  highScore: number;
  gamesPlayed: number;
  lastPlayedAt: number | null;
}

export interface PendingEmailOtp {
  codeHash: string;
  challengeId: string;
  expiresAt: number;
  attempts: number;
}

export interface UserRecord {
  id: string;
  email: string;
  fullName: string;
  role: UserRole;
  passwordHash: string;
  createdAt: number;
  updatedAt: number;
  failedLoginAttempts: number;
  lockedUntil: number | null;
  vault?: VaultProfile;
  mfa: {
    totpEnabled: boolean;
    totpSecret: string | null;
    pendingTotpSecret: string | null;
    lastTotpStep: number | null;
    emailOtpEnabled: boolean;
    backupCodeHashes: string[];
    pendingEmailOtp: PendingEmailOtp | null;
  };
}

export interface SessionRecord {
  id: string;
  userId: string;
  mfaVerified: boolean;
  verifiedMethod: MfaMethod | 'password_only';
  ipAddress: string;
  userAgent: string;
  deviceLabel: string;
  createdAt: number;
  lastActiveAt: number;
  expiresAt: number;
  revokedAt: number | null;
}

export interface AuditLogRecord {
  id: string;
  userId: string | null;
  email: string;
  eventType: AuditEventType;
  outcome: AuditOutcome;
  details: string;
  ipAddress: string;
  userAgent: string;
  timestamp: number;
}

export interface SandboxEmailRecord {
  id: string;
  toEmail: string;
  subject: string;
  code: string;
  expiresAt: number;
  sentAt: number;
}

export interface RuntimeSecuritySettings {
  maxFailedAttempts: number;
  lockoutDurationMinutes: number;
  adminPasscodeHash?: string | null;
}

export interface AuthDatabase {
  users: UserRecord[];
  sessions: SessionRecord[];
  auditLogs: AuditLogRecord[];
  sandboxEmails: SandboxEmailRecord[];
  settings: RuntimeSecuritySettings;
}
