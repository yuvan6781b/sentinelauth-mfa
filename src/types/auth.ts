export type UserRole = 'admin' | 'member';

export type MfaMethod = 'totp' | 'email_otp' | 'backup_code';

export type AuditOutcome = 'success' | 'warning' | 'failure' | 'blocked';

export interface UserMfaStatus {
  totpEnabled: boolean;
  emailOtpEnabled: boolean;
  backupCodesRemaining: number;
  mfaConfigured: boolean;
}

export interface VaultProfile {
  displayName: string;
  vaultTitle: string;
  bio: string;
  points: number;
  highScore: number;
  gamesPlayed: number;
  lastPlayedAt: number | null;
}

export interface UserProfile {
  id: string;
  email: string;
  fullName: string;
  role: UserRole;
  createdAt: number;
  updatedAt: number;
  mfa: UserMfaStatus;
  vault?: VaultProfile;
}

export interface SessionInfo {
  id: string;
  mfaVerified: boolean;
  verifiedMethod: MfaMethod | 'password_only';
  ipAddress: string;
  deviceLabel: string;
  createdAt: number;
  lastActiveAt: number;
  expiresAt: number;
  revokedAt: number | null;
  isCurrent: boolean;
}

export interface MfaChallengeState {
  mfaChallengeToken: string;
  challengeExpiresAt: number;
  availableMethods: MfaMethod[];
  maskedEmail: string;
}

export interface TotpSetupData {
  secret: string;
  otpauthUri: string;
  issuer: string;
  accountName: string;
  digits: number;
  periodSeconds: number;
}

export interface AuditLogEntry {
  id: string;
  userId: string | null;
  email: string;
  eventType: string;
  outcome: AuditOutcome;
  details: string;
  ipAddress: string;
  userAgent: string;
  timestamp: number;
}

export interface SandboxEmail {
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
}

export interface SecurityPolicySpec {
  passwordHashing: string;
  totpStandard: string;
  sessionTokens: string;
  lockoutProtection: string;
  rateLimit: string;
  backupCodes: string;
}

export interface AdminUserSummary {
  id: string;
  email: string;
  fullName: string;
  role: UserRole;
  failedLoginAttempts: number;
  lockedUntil: number | null;
  mfaConfigured: boolean;
  createdAt: number;
}
