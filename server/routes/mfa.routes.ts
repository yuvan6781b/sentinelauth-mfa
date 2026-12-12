import { Router } from 'express';
import { SECURITY_POLICY } from '../config/security.ts';
import { verifyPassword } from '../crypto/password.ts';
import { generateBackupCodes, hashSensitiveCode, verifySensitiveCode } from '../crypto/tokens.ts';
import { buildOtpAuthUri, generateTotpSecret, verifyTotpCode } from '../crypto/totp.ts';
import { requireAuth, type AuthenticatedRequest } from '../middleware/auth.ts';
import { appendAuditLog, mutateDatabase, sanitizeUser } from '../storage/store.ts';
import { extractNonEmptyString, getClientIp, getUserAgent } from '../utils/validation.ts';

const router = Router();
router.use(requireAuth);

router.post('/totp/setup', async (req: AuthenticatedRequest, res) => {
  const userId = req.authUser!.id;
  const secret = generateTotpSecret();

  const updated = await mutateDatabase((db) => {
    const user = db.users.find((u) => u.id === userId);
    if (!user) return null;
    user.mfa.pendingTotpSecret = secret;
    user.updatedAt = Date.now();
    return user;
  });

  if (!updated) {
    res.status(404).json({ error: 'Account not found.' });
    return;
  }

  const otpauthUri = buildOtpAuthUri(updated.email, secret);

  res.json({
    secret,
    otpauthUri,
    issuer: SECURITY_POLICY.totp.issuer,
    accountName: updated.email,
    digits: SECURITY_POLICY.totp.digits,
    periodSeconds: SECURITY_POLICY.totp.periodSeconds,
  });
});

router.post('/totp/enable', async (req: AuthenticatedRequest, res) => {
  const code = extractNonEmptyString(req.body?.code, 16);
  if (!code) {
    res.status(400).json({ error: '6-digit verification code is required.' });
    return;
  }

  const userId = req.authUser!.id;
  const sessionId = req.authSession!.id;
  const ipAddress = getClientIp(req);
  const userAgent = getUserAgent(req);

  const outcome = await mutateDatabase((db) => {
    const user = db.users.find((u) => u.id === userId);
    if (!user || !user.mfa.pendingTotpSecret) {
      return { status: 400 as const, error: 'Start TOTP setup before verifying.' };
    }

    const check = verifyTotpCode(user.mfa.pendingTotpSecret, code);
    if (!check.valid || check.step === undefined) {
      return { status: 401 as const, error: 'Verification code did not match. Check device clock and try again.' };
    }

    user.mfa.totpSecret = user.mfa.pendingTotpSecret;
    user.mfa.pendingTotpSecret = null;
    user.mfa.totpEnabled = true;
    user.mfa.lastTotpStep = check.step;
    user.updatedAt = Date.now();

    // Mark current session as MFA-verified so user stays seamlessly authenticated
    const currentSession = db.sessions.find((s) => s.id === sessionId);
    if (currentSession) {
      currentSession.mfaVerified = true;
      currentSession.verifiedMethod = 'totp';
    }

    let generatedBackupCodes: string[] | null = null;
    if (user.mfa.backupCodeHashes.length === 0) {
      generatedBackupCodes = generateBackupCodes(8);
      user.mfa.backupCodeHashes = generatedBackupCodes.map((c) => hashSensitiveCode(c));
    }

    appendAuditLog(db, {
      userId: user.id,
      email: user.email,
      eventType: 'TOTP_ENROLLED',
      outcome: 'success',
      details: 'Enrolled RFC 6238 TOTP Authenticator App as multifactor method.',
      ipAddress,
      userAgent,
    });

    return { status: 200 as const, user, backupCodes: generatedBackupCodes };
  });

  if (outcome.status !== 200) {
    res.status(outcome.status).json({ error: outcome.error });
    return;
  }

  res.json({
    user: sanitizeUser(outcome.user),
    backupCodes: outcome.backupCodes,
  });
});

router.post('/totp/disable', async (req: AuthenticatedRequest, res) => {
  const password = extractNonEmptyString(req.body?.password, SECURITY_POLICY.password.maxLength);
  const code = extractNonEmptyString(req.body?.code, 32);

  if (!password || !code) {
    res.status(400).json({ error: 'Current password and an authenticator or backup code are required.' });
    return;
  }

  const user = req.authUser!;
  const passwordOk = await verifyPassword(password, user.passwordHash);
  if (!passwordOk) {
    res.status(401).json({ error: 'Current password is incorrect.' });
    return;
  }

  const ipAddress = getClientIp(req);
  const userAgent = getUserAgent(req);

  const outcome = await mutateDatabase((db) => {
    const target = db.users.find((u) => u.id === user.id);
    if (!target || !target.mfa.totpEnabled || !target.mfa.totpSecret) {
      return { status: 400 as const, error: 'TOTP Authenticator is not currently enabled.' };
    }

    const totpCheck = verifyTotpCode(target.mfa.totpSecret, code, target.mfa.lastTotpStep);
    let verified = totpCheck.valid;

    if (!verified) {
      const backupIdx = target.mfa.backupCodeHashes.findIndex((h) => verifySensitiveCode(code, h));
      if (backupIdx !== -1) {
        target.mfa.backupCodeHashes.splice(backupIdx, 1);
        verified = true;
      }
    }

    if (!verified) {
      return { status: 401 as const, error: 'Invalid authenticator or backup code.' };
    }

    target.mfa.totpEnabled = false;
    target.mfa.totpSecret = null;
    target.mfa.pendingTotpSecret = null;
    target.mfa.lastTotpStep = null;
    target.updatedAt = Date.now();

    appendAuditLog(db, {
      userId: target.id,
      email: target.email,
      eventType: 'TOTP_DISABLED',
      outcome: 'warning',
      details: 'Disabled TOTP Authenticator factor after password and second-factor confirmation.',
      ipAddress,
      userAgent,
    });

    return { status: 200 as const, user: target };
  });

  if (outcome.status !== 200) {
    res.status(outcome.status).json({ error: outcome.error });
    return;
  }

  res.json({ user: sanitizeUser(outcome.user) });
});

router.post('/email/toggle', async (req: AuthenticatedRequest, res) => {
  const password = extractNonEmptyString(req.body?.password, SECURITY_POLICY.password.maxLength);
  const enabled = Boolean(req.body?.enabled);

  if (!password) {
    res.status(400).json({ error: 'Password confirmation is required.' });
    return;
  }

  const user = req.authUser!;
  const passwordOk = await verifyPassword(password, user.passwordHash);
  if (!passwordOk) {
    res.status(401).json({ error: 'Current password is incorrect.' });
    return;
  }

  const ipAddress = getClientIp(req);
  const userAgent = getUserAgent(req);
  const sessionId = req.authSession!.id;

  const outcome = await mutateDatabase((db) => {
    const target = db.users.find((u) => u.id === user.id);
    if (!target) return null;

    target.mfa.emailOtpEnabled = enabled;
    target.mfa.pendingEmailOtp = null;
    target.updatedAt = Date.now();

    let generatedBackupCodes: string[] | null = null;
    if (enabled) {
      const currentSession = db.sessions.find((s) => s.id === sessionId);
      if (currentSession && !currentSession.mfaVerified) {
        currentSession.mfaVerified = true;
        currentSession.verifiedMethod = 'email_otp';
      }
      if (target.mfa.backupCodeHashes.length === 0) {
        generatedBackupCodes = generateBackupCodes(8);
        target.mfa.backupCodeHashes = generatedBackupCodes.map((c) => hashSensitiveCode(c));
      }
    }

    appendAuditLog(db, {
      userId: target.id,
      email: target.email,
      eventType: enabled ? 'EMAIL_MFA_ENABLED' : 'EMAIL_MFA_DISABLED',
      outcome: enabled ? 'success' : 'warning',
      details: enabled
        ? 'Enabled Email OTP as a multifactor authentication method.'
        : 'Disabled Email OTP verification.',
      ipAddress,
      userAgent,
    });

    return { user: target, backupCodes: generatedBackupCodes };
  });

  if (!outcome) {
    res.status(404).json({ error: 'Account not found.' });
    return;
  }

  res.json({
    user: sanitizeUser(outcome.user),
    backupCodes: outcome.backupCodes,
  });
});

router.post('/backup-codes/regenerate', async (req: AuthenticatedRequest, res) => {
  const password = extractNonEmptyString(req.body?.password, SECURITY_POLICY.password.maxLength);
  if (!password) {
    res.status(400).json({ error: 'Password confirmation is required.' });
    return;
  }

  const user = req.authUser!;
  const passwordOk = await verifyPassword(password, user.passwordHash);
  if (!passwordOk) {
    res.status(401).json({ error: 'Current password is incorrect.' });
    return;
  }

  const ipAddress = getClientIp(req);
  const userAgent = getUserAgent(req);
  const codes = generateBackupCodes(8);
  const hashes = codes.map((c) => hashSensitiveCode(c));

  const updated = await mutateDatabase((db) => {
    const target = db.users.find((u) => u.id === user.id);
    if (!target) return null;

    target.mfa.backupCodeHashes = hashes;
    target.updatedAt = Date.now();

    appendAuditLog(db, {
      userId: target.id,
      email: target.email,
      eventType: 'BACKUP_CODES_REGENERATED',
      outcome: 'success',
      details: 'Generated 8 fresh single-use recovery backup codes (previous codes invalidated).',
      ipAddress,
      userAgent,
    });

    return target;
  });

  if (!updated) {
    res.status(404).json({ error: 'Account not found.' });
    return;
  }

  res.json({
    user: sanitizeUser(updated),
    backupCodes: codes,
  });
});

export default router;
