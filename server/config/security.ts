import crypto from 'node:crypto';

const runtimeSecret = crypto.randomBytes(32).toString('hex');

export function getAuthSecret(): string {
  const configured = process.env.AUTH_SECRET?.trim();
  return configured && configured.length >= 16 ? configured : runtimeSecret;
}

export const SECURITY_POLICY = {
  scrypt: {
    N: 16384,
    r: 8,
    p: 1,
    keyLen: 64,
  },
  sessionTtlMs: 8 * 60 * 60 * 1000, // 8 hours
  mfaChallengeTtlMs: 5 * 60 * 1000, // 5 minutes
  emailOtpTtlMs: 3 * 60 * 1000, // 3 minutes
  emailOtpMaxAttempts: 3,
  totp: {
    issuer: 'SentinelAuth',
    digits: 6,
    periodSeconds: 30,
    driftWindow: 1,
    algorithm: 'SHA-1',
  },
  lockout: {
    maxFailedAttempts: 5,
    lockoutDurationMs: 5 * 60 * 1000, // 5 minutes
  },
  rateLimit: {
    windowMs: 60 * 1000, // 1 minute
    maxAuthRequests: 60,
  },
  password: {
    minLength: 8,
    maxLength: 128,
  },
} as const;
