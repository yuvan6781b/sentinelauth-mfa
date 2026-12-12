import crypto from 'node:crypto';
import { Router } from 'express';
import { SECURITY_POLICY } from '../config/security.ts';
import { evaluatePasswordStrength, hashPassword, verifyPassword } from '../crypto/password.ts';
import { requireAuth, type AuthenticatedRequest } from '../middleware/auth.ts';
import {
  appendAuditLog,
  ensureUserVault,
  mutateDatabase,
  readDatabase,
  sanitizeSession,
  sanitizeUser,
} from '../storage/store.ts';
import type { SessionRecord } from '../types/auth.types.ts';
import {
  extractNonEmptyString,
  getClientIp,
  getUserAgent,
  normalizeFullName,
} from '../utils/validation.ts';

const router = Router();
router.use(requireAuth);

const SIMULATED_DEVICES = [
  {
    deviceLabel: 'iPhone 16 Pro — Safari iOS',
    ipAddress: '172.58.14.92',
    userAgent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) Safari/604.1',
  },
  {
    deviceLabel: 'Android 15 — Chrome Mobile',
    ipAddress: '104.28.41.17',
    userAgent: 'Mozilla/5.0 (Linux; Android 15; Pixel 9 Pro) Chrome/131.0.0.0 Mobile',
  },
  {
    deviceLabel: 'Windows 11 — Microsoft Edge',
    ipAddress: '198.51.100.44',
    userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Edg/131.0.0.0',
  },
];

router.get('/sessions', async (req: AuthenticatedRequest, res) => {
  const userId = req.authUser!.id;
  const currentSessionId = req.authSession!.id;
  const db = await readDatabase();

  const sessions = db.sessions
    .filter((s) => s.userId === userId)
    .slice(0, 25)
    .map((s) => sanitizeSession(s, currentSessionId));

  res.json({ sessions });
});

router.post('/sessions/simulate', async (req: AuthenticatedRequest, res) => {
  const user = req.authUser!;
  const presetIndex =
    typeof req.body?.presetIndex === 'number' &&
    req.body.presetIndex >= 0 &&
    req.body.presetIndex < SIMULATED_DEVICES.length
      ? req.body.presetIndex
      : crypto.randomInt(0, SIMULATED_DEVICES.length);

  const preset = SIMULATED_DEVICES[presetIndex];
  const ipAddress = getClientIp(req);
  const userAgent = getUserAgent(req);

  const session = await mutateDatabase((db) => {
    const now = Date.now();
    const record: SessionRecord = {
      id: crypto.randomUUID(),
      userId: user.id,
      mfaVerified: user.mfa.totpEnabled || user.mfa.emailOtpEnabled,
      verifiedMethod: user.mfa.totpEnabled ? 'totp' : user.mfa.emailOtpEnabled ? 'email_otp' : 'password_only',
      ipAddress: preset.ipAddress,
      userAgent: preset.userAgent,
      deviceLabel: preset.deviceLabel,
      createdAt: now,
      lastActiveAt: now,
      expiresAt: now + SECURITY_POLICY.sessionTtlMs,
      revokedAt: null,
    };

    db.sessions.unshift(record);
    appendAuditLog(db, {
      userId: user.id,
      email: user.email,
      eventType: 'SESSION_CREATED',
      outcome: 'success',
      details: `Added device session (${preset.deviceLabel}) for multi-device testing.`,
      ipAddress,
      userAgent,
    });
    return record;
  });

  res.status(201).json({ session: sanitizeSession(session, req.authSession!.id) });
});

router.delete('/sessions/:sessionId', async (req: AuthenticatedRequest, res) => {
  const sessionId = extractNonEmptyString(req.params.sessionId, 128);
  if (!sessionId) {
    res.status(400).json({ error: 'Session ID is required.' });
    return;
  }

  const user = req.authUser!;
  const ipAddress = getClientIp(req);
  const userAgent = getUserAgent(req);

  const outcome = await mutateDatabase((db) => {
    const target = db.sessions.find((s) => s.id === sessionId && s.userId === user.id);
    if (!target) {
      return { found: false as const };
    }
    if (target.revokedAt === null) {
      target.revokedAt = Date.now();
    }

    appendAuditLog(db, {
      userId: user.id,
      email: user.email,
      eventType: 'SESSION_REVOKED',
      outcome: 'warning',
      details: `Revoked session on ${target.deviceLabel} (${target.ipAddress}).`,
      ipAddress,
      userAgent,
    });

    return { found: true as const };
  });

  if (!outcome.found) {
    res.status(404).json({ error: 'Session not found.' });
    return;
  }

  res.json({ ok: true });
});

router.post('/sessions/revoke-others', async (req: AuthenticatedRequest, res) => {
  const user = req.authUser!;
  const currentSessionId = req.authSession!.id;
  const ipAddress = getClientIp(req);
  const userAgent = getUserAgent(req);

  const count = await mutateDatabase((db) => {
    const now = Date.now();
    let revokedCount = 0;

    for (const s of db.sessions) {
      if (s.userId === user.id && s.id !== currentSessionId && s.revokedAt === null) {
        s.revokedAt = now;
        revokedCount += 1;
      }
    }

    appendAuditLog(db, {
      userId: user.id,
      email: user.email,
      eventType: 'SESSIONS_REVOKED_ALL',
      outcome: 'warning',
      details: `Revoked ${revokedCount} other active session(s).`,
      ipAddress,
      userAgent,
    });

    return revokedCount;
  });

  res.json({ revokedCount: count });
});

router.get('/audit-logs', async (req: AuthenticatedRequest, res) => {
  const user = req.authUser!;
  const db = await readDatabase();

  const logs =
    user.role === 'admin'
      ? db.auditLogs.slice(0, 200)
      : db.auditLogs.filter((l) => l.userId === user.id || l.email === user.email).slice(0, 200);

  res.json({ logs });
});

router.post('/password', async (req: AuthenticatedRequest, res) => {
  const currentPassword = extractNonEmptyString(req.body?.currentPassword, SECURITY_POLICY.password.maxLength);
  const newPassword = extractNonEmptyString(req.body?.newPassword, SECURITY_POLICY.password.maxLength);
  const revokeOthers = Boolean(req.body?.revokeOthers);

  if (!currentPassword || !newPassword) {
    res.status(400).json({ error: 'Current password and new password are required.' });
    return;
  }

  const strength = evaluatePasswordStrength(newPassword);
  if (!strength.isAcceptable) {
    res.status(400).json({
      error:
        'New password must be at least 8 characters and include uppercase, lowercase, numeric, and symbol characters.',
    });
    return;
  }

  const user = req.authUser!;
  const valid = await verifyPassword(currentPassword, user.passwordHash);
  if (!valid) {
    res.status(401).json({ error: 'Current password is incorrect.' });
    return;
  }

  const newHash = await hashPassword(newPassword);
  const currentSessionId = req.authSession!.id;
  const ipAddress = getClientIp(req);
  const userAgent = getUserAgent(req);

  await mutateDatabase((db) => {
    const target = db.users.find((u) => u.id === user.id);
    if (!target) return;

    target.passwordHash = newHash;
    target.updatedAt = Date.now();

    if (revokeOthers) {
      const now = Date.now();
      for (const s of db.sessions) {
        if (s.userId === user.id && s.id !== currentSessionId && s.revokedAt === null) {
          s.revokedAt = now;
        }
      }
    }

    appendAuditLog(db, {
      userId: target.id,
      email: target.email,
      eventType: 'PASSWORD_CHANGED',
      outcome: 'success',
      details: revokeOthers
        ? 'Updated scrypt password hash and revoked all other sessions.'
        : 'Updated scrypt password hash.',
      ipAddress,
      userAgent,
    });
  });

  res.json({ ok: true });
});

router.get('/policy', async (_req, res) => {
  const db = await readDatabase();
  res.json({
    settings: {
      maxFailedAttempts: db.settings.maxFailedAttempts,
      lockoutDurationMinutes: db.settings.lockoutDurationMinutes,
    },
    policy: {
      passwordHashing: `scrypt (N=${SECURITY_POLICY.scrypt.N}, r=${SECURITY_POLICY.scrypt.r}, p=${SECURITY_POLICY.scrypt.p}, ${SECURITY_POLICY.scrypt.keyLen}-byte key)`,
      totpStandard: `RFC 6238 (${SECURITY_POLICY.totp.algorithm}, ${SECURITY_POLICY.totp.digits} digits, ${SECURITY_POLICY.totp.periodSeconds}s step, ±${SECURITY_POLICY.totp.driftWindow} drift, replay-protected)`,
      sessionTokens: `HMAC-SHA256 signed Bearer tokens (${SECURITY_POLICY.sessionTtlMs / 3600000}h TTL, server-side revocation)`,
      lockoutProtection: `${db.settings.maxFailedAttempts} failed attempts -> ${db.settings.lockoutDurationMinutes}m account lockout`,
      rateLimit: `${SECURITY_POLICY.rateLimit.maxAuthRequests} auth requests / ${SECURITY_POLICY.rateLimit.windowMs / 1000}s per IP`,
      backupCodes: '8 single-use codes (salted SHA-256 at rest)',
    },
  });
});

router.post('/settings', async (req: AuthenticatedRequest, res) => {
  const user = req.authUser!;
  if (user.role !== 'admin') {
    res.status(403).json({ error: 'Only Admin accounts can modify lockout thresholds.' });
    return;
  }

  const maxFailedAttempts = Number(req.body?.maxFailedAttempts);
  const lockoutDurationMinutes = Number(req.body?.lockoutDurationMinutes);

  if (
    !Number.isInteger(maxFailedAttempts) ||
    maxFailedAttempts < 2 ||
    maxFailedAttempts > 15 ||
    !Number.isInteger(lockoutDurationMinutes) ||
    lockoutDurationMinutes < 1 ||
    lockoutDurationMinutes > 60
  ) {
    res.status(400).json({
      error: 'Lockout threshold must be 2–15 attempts and duration 1–60 minutes.',
    });
    return;
  }

  const ipAddress = getClientIp(req);
  const userAgent = getUserAgent(req);

  const settings = await mutateDatabase((db) => {
    db.settings.maxFailedAttempts = maxFailedAttempts;
    db.settings.lockoutDurationMinutes = lockoutDurationMinutes;

    appendAuditLog(db, {
      userId: user.id,
      email: user.email,
      eventType: 'POLICY_UPDATED',
      outcome: 'success',
      details: `Updated lockout policy to ${maxFailedAttempts} attempts / ${lockoutDurationMinutes} minute(s).`,
      ipAddress,
      userAgent,
    });

    return {
      maxFailedAttempts: db.settings.maxFailedAttempts,
      lockoutDurationMinutes: db.settings.lockoutDurationMinutes,
    };
  });

  res.json({ settings });
});

router.get('/admin/users', async (req: AuthenticatedRequest, res) => {
  if (req.authUser!.role !== 'admin') {
    res.status(403).json({ error: 'Admin privileges required.' });
    return;
  }

  const db = await readDatabase();
  const now = Date.now();
  const users = db.users.map((u) => ({
    id: u.id,
    email: u.email,
    fullName: u.fullName,
    role: u.role,
    failedLoginAttempts: u.failedLoginAttempts,
    lockedUntil: u.lockedUntil && u.lockedUntil > now ? u.lockedUntil : null,
    mfaConfigured: u.mfa.totpEnabled || u.mfa.emailOtpEnabled,
    createdAt: u.createdAt,
  }));

  res.json({ users });
});

router.post('/admin/unlock/:userId', async (req: AuthenticatedRequest, res) => {
  const adminUser = req.authUser!;
  if (adminUser.role !== 'admin') {
    res.status(403).json({ error: 'Admin privileges required to unlock accounts.' });
    return;
  }

  const targetUserId = extractNonEmptyString(req.params.userId, 128);
  if (!targetUserId) {
    res.status(400).json({ error: 'User ID is required.' });
    return;
  }

  const ipAddress = getClientIp(req);
  const userAgent = getUserAgent(req);

  const outcome = await mutateDatabase((db) => {
    const target = db.users.find((u) => u.id === targetUserId);
    if (!target) {
      return { found: false as const };
    }

    target.failedLoginAttempts = 0;
    target.lockedUntil = null;
    target.updatedAt = Date.now();

    appendAuditLog(db, {
      userId: target.id,
      email: target.email,
      eventType: 'ACCOUNT_UNLOCKED',
      outcome: 'success',
      details: `Account unlocked by admin ${adminUser.email}.`,
      ipAddress,
      userAgent,
    });

    return { found: true as const };
  });

  if (!outcome.found) {
    res.status(404).json({ error: 'User account not found.' });
    return;
  }

  res.json({ ok: true });
});

router.get('/vault', (req: AuthenticatedRequest, res) => {
  const user = sanitizeUser(req.authUser!);
  res.json({ vault: user.vault, user });
});

router.post('/vault/profile', async (req: AuthenticatedRequest, res) => {
  const displayName = normalizeFullName(req.body?.displayName);
  const vaultTitle = extractNonEmptyString(req.body?.vaultTitle, 60);
  const bioRaw = typeof req.body?.bio === 'string' ? req.body.bio.trim() : '';

  if (!displayName) {
    res.status(400).json({ error: 'Display name must be between 2 and 80 characters.' });
    return;
  }
  if (!vaultTitle) {
    res.status(400).json({ error: 'Vault codename / title is required (max 60 chars).' });
    return;
  }
  if (bioRaw.length > 240) {
    res.status(400).json({ error: 'Vault bio must be 240 characters or less.' });
    return;
  }

  const user = req.authUser!;
  const ipAddress = getClientIp(req);
  const userAgent = getUserAgent(req);

  const updated = await mutateDatabase((db) => {
    const target = db.users.find((u) => u.id === user.id);
    if (!target) return null;

    const vault = ensureUserVault(target);
    vault.displayName = displayName;
    vault.vaultTitle = vaultTitle;
    vault.bio = bioRaw || 'Protected by SentinelAuth multifactor authentication.';
    target.fullName = displayName;
    target.updatedAt = Date.now();

    appendAuditLog(db, {
      userId: target.id,
      email: target.email,
      eventType: 'VAULT_PROFILE_UPDATED',
      outcome: 'success',
      details: `Updated protected Vault profile (${vaultTitle}).`,
      ipAddress,
      userAgent,
    });

    return sanitizeUser(target);
  });

  if (!updated) {
    res.status(404).json({ error: 'Account not found.' });
    return;
  }

  res.json({ user: updated, vault: updated.vault });
});

router.post('/vault/score', async (req: AuthenticatedRequest, res) => {
  const rawScore = Number(req.body?.score);
  const rawHits = Number(req.body?.hits ?? 0);

  if (!Number.isInteger(rawScore) || rawScore < 0 || rawScore > 25000) {
    res.status(400).json({ error: 'Valid game score (0–25000) is required.' });
    return;
  }

  const hits = Number.isInteger(rawHits) && rawHits >= 0 ? Math.min(rawHits, 500) : 0;
  const user = req.authUser!;
  const ipAddress = getClientIp(req);
  const userAgent = getUserAgent(req);

  const updated = await mutateDatabase((db) => {
    const target = db.users.find((u) => u.id === user.id);
    if (!target) return null;

    const vault = ensureUserVault(target);
    const now = Date.now();
    vault.points += rawScore;
    vault.highScore = Math.max(vault.highScore, rawScore);
    vault.gamesPlayed += 1;
    vault.lastPlayedAt = now;
    target.updatedAt = now;

    appendAuditLog(db, {
      userId: target.id,
      email: target.email,
      eventType: 'VAULT_GAME_SCORED',
      outcome: 'success',
      details: `Saved Reflex Vault run: +${rawScore} pts (${hits} hits). Total: ${vault.points} pts.`,
      ipAddress,
      userAgent,
    });

    return sanitizeUser(target);
  });

  if (!updated) {
    res.status(404).json({ error: 'Account not found.' });
    return;
  }

  res.json({ user: updated, vault: updated.vault, earnedPoints: rawScore });
});

export default router;
