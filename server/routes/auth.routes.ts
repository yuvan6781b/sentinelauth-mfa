import crypto from 'node:crypto';
import { Router } from 'express';
import { getAdminSignupPasscode, SECURITY_POLICY } from '../config/security.ts';
import { evaluatePasswordStrength, hashPassword, verifyPassword } from '../crypto/password.ts';
import {
  generateBackupCodes,
  generateNumericOtp,
  hashSensitiveCode,
  signToken,
  verifySensitiveCode,
  verifyToken,
} from '../crypto/tokens.ts';
import { verifyTotpCode } from '../crypto/totp.ts';
import {
  authRateLimiter,
  requireAuth,
  type AuthenticatedRequest,
  type MfaChallengeTokenPayload,
  type SessionTokenPayload,
} from '../middleware/auth.ts';
import {
  appendAuditLog,
  appendSandboxEmail,
  mutateDatabase,
  readDatabase,
  sanitizeSession,
  sanitizeUser,
} from '../storage/store.ts';
import type { MfaMethod, SessionRecord, UserRecord, UserRole } from '../types/auth.types.ts';
import {
  extractNonEmptyString,
  getClientIp,
  getUserAgent,
  normalizeEmail,
  normalizeFullName,
  parseDeviceLabel,
} from '../utils/validation.ts';

const router = Router();

function maskEmail(email: string): string {
  const [local, domain] = email.split('@');
  if (!local || !domain) return email;
  const visible = local.slice(0, Math.min(2, local.length));
  return `${visible}${'*'.repeat(Math.max(2, local.length - visible.length))}@${domain}`;
}

function getAvailableMfaMethods(user: UserRecord): MfaMethod[] {
  const methods: MfaMethod[] = [];
  if (user.mfa.totpEnabled) methods.push('totp');
  if (user.mfa.emailOtpEnabled) methods.push('email_otp');
  if (user.mfa.backupCodeHashes.length > 0 && (user.mfa.totpEnabled || user.mfa.emailOtpEnabled)) {
    methods.push('backup_code');
  }
  return methods;
}

function buildCompliantDemoPassword(): string {
  const upper = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
  const lower = 'abcdefghijkmnopqrstuvwxyz';
  const digits = '23456789';
  const symbols = '!@#$%&*';
  const pick = (pool: string) => pool[crypto.randomInt(0, pool.length)];

  return (
    'Sa' +
    pick(upper) +
    pick(lower) +
    pick(digits) +
    pick(symbols) +
    pick(upper) +
    pick(lower) +
    pick(digits) +
    pick(symbols) +
    crypto.randomInt(10, 99)
  );
}

router.post('/demo-account', authRateLimiter, async (req, res) => {
  const requestedRole: UserRole = req.body?.role === 'admin' ? 'admin' : 'member';
  const email =
    requestedRole === 'admin'
      ? 'demo.admin@sentinelauth.local'
      : 'demo.user@sentinelauth.local';
  const fullName = requestedRole === 'admin' ? 'Alex Rivera (Admin)' : 'Jordan Patel (User)';
  const demoPassword = buildCompliantDemoPassword();
  const passwordHash = await hashPassword(demoPassword);
  const ipAddress = getClientIp(req);
  const userAgent = getUserAgent(req);

  await mutateDatabase((db) => {
    const now = Date.now();
    let user = db.users.find((u) => u.email === email);

    if (!user) {
      const backupCodes = generateBackupCodes(8);
      user = {
        id: crypto.randomUUID(),
        email,
        fullName,
        role: requestedRole,
        passwordHash,
        createdAt: now,
        updatedAt: now,
        failedLoginAttempts: 0,
        lockedUntil: null,
        mfa: {
          totpEnabled: false,
          totpSecret: null,
          pendingTotpSecret: null,
          lastTotpStep: null,
          emailOtpEnabled: false,
          backupCodeHashes: backupCodes.map((c) => hashSensitiveCode(c)),
          pendingEmailOtp: null,
        },
      };
      db.users.push(user);

      // Seed realistic multi-device session records for immediate session control testing
      const sampleDevices = [
        {
          deviceLabel: 'iPhone 16 Pro — Safari iOS',
          ipAddress: '172.58.14.92',
          userAgent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15',
          offsetMs: 18 * 60 * 1000,
        },
        {
          deviceLabel: 'Android 15 — Chrome Mobile',
          ipAddress: '104.28.41.17',
          userAgent: 'Mozilla/5.0 (Linux; Android 15; Pixel 9 Pro) Chrome/131.0.0.0 Mobile',
          offsetMs: 54 * 60 * 1000,
        },
        {
          deviceLabel: 'Windows 11 — Microsoft Edge',
          ipAddress: '198.51.100.44',
          userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Edg/131.0.0.0',
          offsetMs: 110 * 60 * 1000,
        },
      ];

      for (const dev of sampleDevices) {
        db.sessions.unshift({
          id: crypto.randomUUID(),
          userId: user.id,
          mfaVerified: true,
          verifiedMethod: 'totp',
          ipAddress: dev.ipAddress,
          userAgent: dev.userAgent,
          deviceLabel: dev.deviceLabel,
          createdAt: now - dev.offsetMs,
          lastActiveAt: now - Math.floor(dev.offsetMs / 2),
          expiresAt: now + SECURITY_POLICY.sessionTtlMs,
          revokedAt: null,
        });
      }

      appendAuditLog(db, {
        userId: user.id,
        email: user.email,
        eventType: 'USER_REGISTERED',
        outcome: 'success',
        details: `Provisioned interactive ${requestedRole} demo account for live evaluation.`,
        ipAddress,
        userAgent,
      });
    } else {
      user.passwordHash = passwordHash;
      user.failedLoginAttempts = 0;
      user.lockedUntil = null;
      user.updatedAt = now;
    }
  });

  res.json({
    email,
    password: demoPassword,
    role: requestedRole,
  });
});

interface AdminSignupTokenPayload extends Record<string, unknown> {
  type: 'admin_signup';
}

function verifyEnvPasscode(candidate: string, envPasscode: string): boolean {
  const actual = crypto.createHash('sha256').update(candidate).digest();
  const expected = crypto.createHash('sha256').update(envPasscode).digest();
  return crypto.timingSafeEqual(actual, expected);
}

router.get('/admin-passcode/status', async (_req, res) => {
  const envPasscode = getAdminSignupPasscode();
  const db = await readDatabase();
  const configured = Boolean(envPasscode || db.settings.adminPasscodeHash);
  res.json({ configured });
});

router.post('/admin-passcode/setup', authRateLimiter, async (req, res) => {
  const envPasscode = getAdminSignupPasscode();
  if (envPasscode) {
    res.status(409).json({ error: 'Admin passcode is already configured by the server.' });
    return;
  }

  const passcode = extractNonEmptyString(req.body?.passcode, 128);
  if (!passcode || passcode.length < 4) {
    res.status(400).json({ error: 'Admin passcode must be at least 4 characters.' });
    return;
  }

  const ipAddress = getClientIp(req);
  const userAgent = getUserAgent(req);
  const passcodeHash = await hashPassword(passcode);

  const outcome = await mutateDatabase((db) => {
    if (db.settings.adminPasscodeHash) {
      return { conflict: true as const };
    }
    db.settings.adminPasscodeHash = passcodeHash;
    appendAuditLog(db, {
      userId: null,
      email: 'system@sentinelauth.local',
      eventType: 'ADMIN_PASSCODE_CONFIGURED',
      outcome: 'success',
      details: 'Configured server-side scrypt hash for Admin signup passcode.',
      ipAddress,
      userAgent,
    });
    return { conflict: false as const };
  });

  if (outcome.conflict) {
    res.status(409).json({ error: 'Admin passcode is already configured.' });
    return;
  }

  const adminGrantToken = signToken<AdminSignupTokenPayload>(
    { type: 'admin_signup' },
    10 * 60 * 1000
  );
  res.status(201).json({ verified: true, configured: true, adminGrantToken });
});

router.post('/admin-passcode/verify', authRateLimiter, async (req, res) => {
  const passcode = extractNonEmptyString(req.body?.passcode, 128);
  if (!passcode) {
    res.status(400).json({ error: 'Admin passcode is required.' });
    return;
  }

  const envPasscode = getAdminSignupPasscode();
  const db = await readDatabase();
  let isValid = false;

  if (envPasscode) {
    isValid = verifyEnvPasscode(passcode, envPasscode);
  } else if (db.settings.adminPasscodeHash) {
    isValid = await verifyPassword(passcode, db.settings.adminPasscodeHash);
  } else {
    res.status(400).json({ error: 'No admin passcode configured yet. Set one first.' });
    return;
  }

  if (!isValid) {
    const ipAddress = getClientIp(req);
    const userAgent = getUserAgent(req);
    await mutateDatabase((mutDb) => {
      appendAuditLog(mutDb, {
        userId: null,
        email: 'signup@sentinelauth.local',
        eventType: 'ADMIN_PASSCODE_FAILED',
        outcome: 'blocked',
        details: 'Rejected invalid Admin signup passcode attempt.',
        ipAddress,
        userAgent,
      });
    });
    res.status(401).json({ error: 'Incorrect admin passcode. Admin option remains locked.' });
    return;
  }

  const adminGrantToken = signToken<AdminSignupTokenPayload>(
    { type: 'admin_signup' },
    10 * 60 * 1000
  );
  res.json({ verified: true, adminGrantToken });
});

router.post('/register', authRateLimiter, async (req, res) => {
  const email = normalizeEmail(req.body?.email);
  const fullName = normalizeFullName(req.body?.fullName);
  const password = extractNonEmptyString(req.body?.password, SECURITY_POLICY.password.maxLength);
  const requestedRole: UserRole = req.body?.role === 'admin' ? 'admin' : 'member';
  const adminGrantToken = extractNonEmptyString(req.body?.adminGrantToken, 2048);

  if (!email) {
    res.status(400).json({ error: 'Please provide a valid email address.' });
    return;
  }
  if (!fullName) {
    res.status(400).json({ error: 'Full name must be between 2 and 80 characters.' });
    return;
  }
  if (!password) {
    res.status(400).json({ error: 'Password is required.' });
    return;
  }

  if (requestedRole === 'admin') {
    const grantPayload = adminGrantToken
      ? verifyToken<AdminSignupTokenPayload>(adminGrantToken)
      : null;
    if (!grantPayload || grantPayload.type !== 'admin_signup') {
      res.status(403).json({
        error: 'Valid admin passcode verification is required to register an Admin account.',
      });
      return;
    }
  }

  const strength = evaluatePasswordStrength(password);
  if (!strength.isAcceptable) {
    res.status(400).json({
      error:
        'Password must be at least 8 characters and include uppercase, lowercase, numeric, and symbol characters.',
    });
    return;
  }

  const ipAddress = getClientIp(req);
  const userAgent = getUserAgent(req);
  const passwordHash = await hashPassword(password);
  const generatedBackupCodes = generateBackupCodes(8);
  const backupCodeHashes = generatedBackupCodes.map((c) => hashSensitiveCode(c));

  const outcome = await mutateDatabase((db) => {
    const existing = db.users.find((u) => u.email === email);
    if (existing) {
      return { conflict: true as const };
    }

    const now = Date.now();
    const user: UserRecord = {
      id: crypto.randomUUID(),
      email,
      fullName,
      role: requestedRole,
      passwordHash,
      createdAt: now,
      updatedAt: now,
      failedLoginAttempts: 0,
      lockedUntil: null,
      mfa: {
        totpEnabled: false,
        totpSecret: null,
        pendingTotpSecret: null,
        lastTotpStep: null,
        emailOtpEnabled: false,
        backupCodeHashes,
        pendingEmailOtp: null,
      },
    };

    const session: SessionRecord = {
      id: crypto.randomUUID(),
      userId: user.id,
      mfaVerified: false,
      verifiedMethod: 'password_only',
      ipAddress,
      userAgent,
      deviceLabel: parseDeviceLabel(userAgent),
      createdAt: now,
      lastActiveAt: now,
      expiresAt: now + SECURITY_POLICY.sessionTtlMs,
      revokedAt: null,
    };

    db.users.push(user);
    db.sessions.unshift(session);

    appendAuditLog(db, {
      userId: user.id,
      email: user.email,
      eventType: 'USER_REGISTERED',
      outcome: 'success',
      details: `Registered ${user.role} account with salted scrypt hash and 8 emergency backup codes.`,
      ipAddress,
      userAgent,
    });

    return { conflict: false as const, user, session };
  });

  if (outcome.conflict) {
    res.status(409).json({ error: 'An account with this email already exists. Switch to Sign In to log in.' });
    return;
  }

  const token = signToken<SessionTokenPayload>(
    {
      type: 'session',
      sub: outcome.user.id,
      sid: outcome.session.id,
    },
    SECURITY_POLICY.sessionTtlMs
  );

  res.status(201).json({
    token,
    user: sanitizeUser(outcome.user),
    session: sanitizeSession(outcome.session, outcome.session.id),
    backupCodes: generatedBackupCodes,
  });
});

router.post('/login', authRateLimiter, async (req, res) => {
  const email = normalizeEmail(req.body?.email);
  const password = extractNonEmptyString(req.body?.password, SECURITY_POLICY.password.maxLength);

  if (!email || !password) {
    res.status(400).json({ error: 'Valid email and password are required.' });
    return;
  }

  const ipAddress = getClientIp(req);
  const userAgent = getUserAgent(req);

  const snapshot = await readDatabase();
  const matchedUser = snapshot.users.find((u) => u.email === email);
  const maxFailedAttempts = snapshot.settings.maxFailedAttempts;
  const lockoutDurationMs = snapshot.settings.lockoutDurationMinutes * 60_000;

  if (!matchedUser) {
    await verifyPassword(
      password,
      'scrypt$16384$8$1$00000000000000000000000000000000$' + '0'.repeat(128)
    );
    await mutateDatabase((db) => {
      appendAuditLog(db, {
        userId: null,
        email,
        eventType: 'LOGIN_FAILED',
        outcome: 'failure',
        details: 'Sign-in attempt for unrecognized email address.',
        ipAddress,
        userAgent,
      });
    });
    res.status(401).json({ error: 'Invalid email or password.' });
    return;
  }

  if (matchedUser.lockedUntil && matchedUser.lockedUntil > Date.now()) {
    const remainingSeconds = Math.ceil((matchedUser.lockedUntil - Date.now()) / 1000);
    await mutateDatabase((db) => {
      appendAuditLog(db, {
        userId: matchedUser.id,
        email: matchedUser.email,
        eventType: 'ACCOUNT_LOCKED',
        outcome: 'blocked',
        details: `Blocked login attempt while account lockout active (${remainingSeconds}s remaining).`,
        ipAddress,
        userAgent,
      });
    });
    res.status(423).json({
      error: `Account locked due to repeated failed attempts. Try again in ${remainingSeconds}s.`,
      lockedUntil: matchedUser.lockedUntil,
    });
    return;
  }

  const passwordValid = await verifyPassword(password, matchedUser.passwordHash);

  if (!passwordValid) {
    const lockResult = await mutateDatabase((db) => {
      const user = db.users.find((u) => u.id === matchedUser.id);
      if (!user) return { lockedUntil: null as number | null, attemptsLeft: 0 };

      if (user.lockedUntil && user.lockedUntil <= Date.now()) {
        user.failedLoginAttempts = 0;
        user.lockedUntil = null;
      }

      const limit = db.settings.maxFailedAttempts;
      const lockMs = db.settings.lockoutDurationMinutes * 60_000;
      user.failedLoginAttempts += 1;
      const reachedThreshold = user.failedLoginAttempts >= limit;

      if (reachedThreshold) {
        user.lockedUntil = Date.now() + lockMs;
        appendAuditLog(db, {
          userId: user.id,
          email: user.email,
          eventType: 'ACCOUNT_LOCKED',
          outcome: 'blocked',
          details: `Account blocked for ${db.settings.lockoutDurationMinutes} minute(s) after ${user.failedLoginAttempts} failed password attempts.`,
          ipAddress,
          userAgent,
        });
      } else {
        appendAuditLog(db, {
          userId: user.id,
          email: user.email,
          eventType: 'LOGIN_FAILED',
          outcome: 'failure',
          details: `Invalid password attempt (${user.failedLoginAttempts}/${limit}).`,
          ipAddress,
          userAgent,
        });
      }

      return {
        lockedUntil: user.lockedUntil,
        attemptsLeft: Math.max(0, limit - user.failedLoginAttempts),
      };
    });

    if (lockResult.lockedUntil) {
      res.status(423).json({
        error: `Account locked for ${Math.round(lockoutDurationMs / 60_000)} minute(s) after ${maxFailedAttempts} consecutive failed sign-in attempts.`,
        lockedUntil: lockResult.lockedUntil,
      });
      return;
    }

    res.status(401).json({
      error: `Invalid email or password. ${lockResult.attemptsLeft} attempt(s) remaining before temporary lockout.`,
    });
    return;
  }

  const mfaRequired = matchedUser.mfa.totpEnabled || matchedUser.mfa.emailOtpEnabled;

  if (mfaRequired) {
    const challengeId = crypto.randomUUID();
    const challengeExpiresAt = Date.now() + SECURITY_POLICY.mfaChallengeTtlMs;

    await mutateDatabase((db) => {
      const user = db.users.find((u) => u.id === matchedUser.id);
      if (!user) return;
      user.failedLoginAttempts = 0;
      user.lockedUntil = null;

      appendAuditLog(db, {
        userId: user.id,
        email: user.email,
        eventType: 'MFA_CHALLENGE_ISSUED',
        outcome: 'success',
        details: `Primary password verified; awaiting second factor (${getAvailableMfaMethods(user).join(', ')}).`,
        ipAddress,
        userAgent,
      });
    });

    const mfaChallengeToken = signToken<MfaChallengeTokenPayload>(
      {
        type: 'mfa_challenge',
        sub: matchedUser.id,
        cid: challengeId,
      },
      SECURITY_POLICY.mfaChallengeTtlMs
    );

    res.json({
      mfaRequired: true,
      mfaChallengeToken,
      challengeExpiresAt,
      availableMethods: getAvailableMfaMethods(matchedUser),
      maskedEmail: maskEmail(matchedUser.email),
    });
    return;
  }

  const loginResult = await mutateDatabase((db) => {
    const user = db.users.find((u) => u.id === matchedUser.id);
    if (!user) return null;

    user.failedLoginAttempts = 0;
    user.lockedUntil = null;

    const now = Date.now();
    const session: SessionRecord = {
      id: crypto.randomUUID(),
      userId: user.id,
      mfaVerified: false,
      verifiedMethod: 'password_only',
      ipAddress,
      userAgent,
      deviceLabel: parseDeviceLabel(userAgent),
      createdAt: now,
      lastActiveAt: now,
      expiresAt: now + SECURITY_POLICY.sessionTtlMs,
      revokedAt: null,
    };

    db.sessions.unshift(session);
    appendAuditLog(db, {
      userId: user.id,
      email: user.email,
      eventType: 'LOGIN_SUCCESS',
      outcome: 'success',
      details: 'Signed in with password (MFA not yet enrolled).',
      ipAddress,
      userAgent,
    });

    return { user, session };
  });

  if (!loginResult) {
    res.status(500).json({ error: 'Unable to complete sign-in.' });
    return;
  }

  const token = signToken<SessionTokenPayload>(
    {
      type: 'session',
      sub: loginResult.user.id,
      sid: loginResult.session.id,
    },
    SECURITY_POLICY.sessionTtlMs
  );

  res.json({
    mfaRequired: false,
    token,
    user: sanitizeUser(loginResult.user),
    session: sanitizeSession(loginResult.session, loginResult.session.id),
  });
});

router.post('/mfa/email-otp/send', authRateLimiter, async (req, res) => {
  const challengeToken = extractNonEmptyString(req.body?.mfaChallengeToken, 2048);
  if (!challengeToken) {
    res.status(400).json({ error: 'Active MFA challenge token is required.' });
    return;
  }

  const payload = verifyToken<MfaChallengeTokenPayload>(challengeToken);
  if (!payload || payload.type !== 'mfa_challenge') {
    res.status(401).json({ error: 'MFA challenge has expired. Please sign in again.' });
    return;
  }

  const ipAddress = getClientIp(req);
  const userAgent = getUserAgent(req);
  const code = generateNumericOtp(6);
  const codeHash = hashSensitiveCode(code);

  const result = await mutateDatabase((db) => {
    const user = db.users.find((u) => u.id === payload.sub);
    if (!user || !user.mfa.emailOtpEnabled) {
      return { ok: false as const };
    }

    const serverNow = Date.now();
    const expiresAt = serverNow + SECURITY_POLICY.emailOtpTtlMs;

    user.mfa.pendingEmailOtp = {
      codeHash,
      challengeId: payload.cid,
      expiresAt,
      attempts: 0,
    };

    appendSandboxEmail(db, {
      toEmail: user.email,
      subject: 'Your SentinelAuth One-Time Verification Code',
      code,
      expiresAt,
    });

    appendAuditLog(db, {
      userId: user.id,
      email: user.email,
      eventType: 'EMAIL_OTP_DISPATCHED',
      outcome: 'success',
      details: 'Dispatched 180-second (3-minute) 6-digit Email OTP verification code.',
      ipAddress,
      userAgent,
    });

    return {
      ok: true as const,
      maskedEmail: maskEmail(user.email),
      serverNow,
      expiresAt,
    };
  });

  if (!result.ok) {
    res.status(400).json({ error: 'Email OTP is not enabled for this account.' });
    return;
  }

  const ttlSeconds = Math.round(SECURITY_POLICY.emailOtpTtlMs / 1000);
  res.json({
    sent: true,
    maskedEmail: result.maskedEmail,
    serverNow: result.serverNow,
    expiresAt: result.expiresAt,
    ttlSeconds,
    deliveryMode: 'sandbox',
    message: `6-digit verification code generated (${ttlSeconds}s window). SMTP is not configured, so the code was delivered to the Live Sandbox Inbox below.`,
  });
});

router.get('/sandbox-inbox', async (req, res) => {
  const challengeToken = req.headers['x-mfa-challenge'];
  if (typeof challengeToken !== 'string' || !challengeToken.trim()) {
    res.status(401).json({ error: 'Valid MFA challenge header required.' });
    return;
  }

  const payload = verifyToken<MfaChallengeTokenPayload>(challengeToken.trim());
  if (!payload || payload.type !== 'mfa_challenge') {
    res.status(401).json({ error: 'MFA challenge expired or invalid.' });
    return;
  }

  const db = await readDatabase();
  const user = db.users.find((u) => u.id === payload.sub);
  if (!user) {
    res.status(404).json({ error: 'Account not found.' });
    return;
  }

  const now = Date.now();
  const messages = db.sandboxEmails
    .filter((msg) => msg.toEmail === user.email && msg.expiresAt > now)
    .slice(0, 5);

  res.json({ messages });
});

router.post('/mfa/verify', authRateLimiter, async (req, res) => {
  const challengeToken = extractNonEmptyString(req.body?.mfaChallengeToken, 2048);
  const method = req.body?.method as MfaMethod | undefined;
  const code = extractNonEmptyString(req.body?.code, 32);

  if (!challengeToken || !code || !method || !['totp', 'email_otp', 'backup_code'].includes(method)) {
    res.status(400).json({ error: 'MFA challenge token, verification method, and code are required.' });
    return;
  }

  const payload = verifyToken<MfaChallengeTokenPayload>(challengeToken);
  if (!payload || payload.type !== 'mfa_challenge') {
    res.status(401).json({ error: 'MFA challenge has expired. Please sign in again.' });
    return;
  }

  const ipAddress = getClientIp(req);
  const userAgent = getUserAgent(req);

  const outcome = await mutateDatabase((db) => {
    const user = db.users.find((u) => u.id === payload.sub);
    if (!user) {
      return { status: 404 as const, error: 'Account not found.' };
    }

    if (method === 'totp') {
      if (!user.mfa.totpEnabled || !user.mfa.totpSecret) {
        return { status: 400 as const, error: 'Authenticator app TOTP is not enabled.' };
      }

      const check = verifyTotpCode(user.mfa.totpSecret, code, user.mfa.lastTotpStep);
      if (check.replayed) {
        appendAuditLog(db, {
          userId: user.id,
          email: user.email,
          eventType: 'MFA_FAILED',
          outcome: 'blocked',
          details: 'Blocked replayed TOTP code within the same 30-second step.',
          ipAddress,
          userAgent,
        });
        return {
          status: 401 as const,
          error: 'This code was already used. Wait for the next 30-second authenticator code.',
        };
      }

      if (!check.valid || check.step === undefined) {
        appendAuditLog(db, {
          userId: user.id,
          email: user.email,
          eventType: 'MFA_FAILED',
          outcome: 'failure',
          details: 'Invalid 6-digit TOTP verification code submitted.',
          ipAddress,
          userAgent,
        });
        return { status: 401 as const, error: 'Invalid 6-digit authenticator code.' };
      }

      user.mfa.lastTotpStep = check.step;
    } else if (method === 'email_otp') {
      const pending = user.mfa.pendingEmailOtp;
      if (!user.mfa.emailOtpEnabled || !pending || pending.challengeId !== payload.cid) {
        return { status: 400 as const, error: 'Please request an Email OTP code first.' };
      }

      if (pending.expiresAt <= Date.now()) {
        user.mfa.pendingEmailOtp = null;
        return { status: 401 as const, error: 'Email OTP code has expired. Request a new code.' };
      }

      if (pending.attempts >= SECURITY_POLICY.emailOtpMaxAttempts) {
        user.mfa.pendingEmailOtp = null;
        return { status: 429 as const, error: 'Maximum Email OTP attempts exceeded. Request a new code.' };
      }

      const valid = verifySensitiveCode(code.replace(/\s+/g, ''), pending.codeHash);
      if (!valid) {
        pending.attempts += 1;
        appendAuditLog(db, {
          userId: user.id,
          email: user.email,
          eventType: 'MFA_FAILED',
          outcome: 'failure',
          details: `Invalid Email OTP submitted (${pending.attempts}/${SECURITY_POLICY.emailOtpMaxAttempts}).`,
          ipAddress,
          userAgent,
        });
        return { status: 401 as const, error: 'Invalid Email OTP verification code.' };
      }

      user.mfa.pendingEmailOtp = null;
    } else if (method === 'backup_code') {
      const normalized = code.trim().toUpperCase();
      const idx = user.mfa.backupCodeHashes.findIndex((h) => verifySensitiveCode(normalized, h));
      if (idx === -1) {
        appendAuditLog(db, {
          userId: user.id,
          email: user.email,
          eventType: 'MFA_FAILED',
          outcome: 'failure',
          details: 'Invalid or already redeemed recovery backup code.',
          ipAddress,
          userAgent,
        });
        return { status: 401 as const, error: 'Invalid or already used recovery backup code.' };
      }

      user.mfa.backupCodeHashes.splice(idx, 1);
      appendAuditLog(db, {
        userId: user.id,
        email: user.email,
        eventType: 'BACKUP_CODE_USED',
        outcome: 'success',
        details: `Single-use recovery code redeemed (${user.mfa.backupCodeHashes.length} remaining).`,
        ipAddress,
        userAgent,
      });
    }

    const now = Date.now();
    const session: SessionRecord = {
      id: crypto.randomUUID(),
      userId: user.id,
      mfaVerified: true,
      verifiedMethod: method,
      ipAddress,
      userAgent,
      deviceLabel: parseDeviceLabel(userAgent),
      createdAt: now,
      lastActiveAt: now,
      expiresAt: now + SECURITY_POLICY.sessionTtlMs,
      revokedAt: null,
    };

    db.sessions.unshift(session);
    appendAuditLog(db, {
      userId: user.id,
      email: user.email,
      eventType: 'MFA_VERIFIED',
      outcome: 'success',
      details: `Multifactor challenge passed via ${method.toUpperCase()}.`,
      ipAddress,
      userAgent,
    });

    return { status: 200 as const, user, session };
  });

  if (outcome.status !== 200) {
    res.status(outcome.status).json({ error: outcome.error });
    return;
  }

  const token = signToken<SessionTokenPayload>(
    {
      type: 'session',
      sub: outcome.user.id,
      sid: outcome.session.id,
    },
    SECURITY_POLICY.sessionTtlMs
  );

  res.json({
    token,
    user: sanitizeUser(outcome.user),
    session: sanitizeSession(outcome.session, outcome.session.id),
  });
});

router.post('/logout', requireAuth, async (req: AuthenticatedRequest, res) => {
  const user = req.authUser!;
  const session = req.authSession!;
  const ipAddress = getClientIp(req);
  const userAgent = getUserAgent(req);

  await mutateDatabase((db) => {
    const target = db.sessions.find((s) => s.id === session.id);
    if (target && target.revokedAt === null) {
      target.revokedAt = Date.now();
    }
    appendAuditLog(db, {
      userId: user.id,
      email: user.email,
      eventType: 'LOGOUT',
      outcome: 'success',
      details: 'User signed out and revoked active session token.',
      ipAddress,
      userAgent,
    });
  });

  res.json({ ok: true });
});

router.get('/me', requireAuth, (req: AuthenticatedRequest, res) => {
  res.json({
    user: sanitizeUser(req.authUser!),
    session: sanitizeSession(req.authSession!, req.authSession!.id),
  });
});

export default router;
