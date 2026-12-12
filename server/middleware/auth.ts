import type { NextFunction, Request, Response } from 'express';
import { SECURITY_POLICY } from '../config/security.ts';
import { verifyToken } from '../crypto/tokens.ts';
import { mutateDatabase, readDatabase } from '../storage/store.ts';
import type { SessionRecord, UserRecord } from '../types/auth.types.ts';
import { getClientIp } from '../utils/validation.ts';

export interface SessionTokenPayload extends Record<string, unknown> {
  type: 'session';
  sub: string;
  sid: string;
}

export interface MfaChallengeTokenPayload extends Record<string, unknown> {
  type: 'mfa_challenge';
  sub: string;
  cid: string;
}

export interface AuthenticatedRequest extends Request {
  authUser?: UserRecord;
  authSession?: SessionRecord;
}

interface RateBucket {
  timestamps: number[];
}

const ipBuckets = new Map<string, RateBucket>();

export function authRateLimiter(req: Request, res: Response, next: NextFunction): void {
  const ip = getClientIp(req);
  const now = Date.now();
  const windowStart = now - SECURITY_POLICY.rateLimit.windowMs;

  const bucket = ipBuckets.get(ip) ?? { timestamps: [] };
  bucket.timestamps = bucket.timestamps.filter((ts) => ts > windowStart);

  if (bucket.timestamps.length >= SECURITY_POLICY.rateLimit.maxAuthRequests) {
    res.status(429).json({
      error: 'Too many authentication requests. Please wait a minute before trying again.',
    });
    return;
  }

  bucket.timestamps.push(now);
  ipBuckets.set(ip, bucket);
  next();
}

export async function requireAuth(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Authentication required.' });
    return;
  }

  const token = header.slice('Bearer '.length).trim();
  const payload = verifyToken<SessionTokenPayload>(token);
  if (!payload || payload.type !== 'session' || !payload.sub || !payload.sid) {
    res.status(401).json({ error: 'Session token is invalid or expired.' });
    return;
  }

  const db = await readDatabase();
  const user = db.users.find((u) => u.id === payload.sub);
  const session = db.sessions.find((s) => s.id === payload.sid && s.userId === payload.sub);

  if (!user || !session || session.revokedAt !== null) {
    res.status(401).json({
      error: 'You have been signed out by the user',
      revoked: true,
    });
    return;
  }

  if (session.expiresAt <= Date.now()) {
    res.status(401).json({
      error: 'Session has expired. Please sign in again.',
      expired: true,
    });
    return;
  }

  const requiresMfaVerification = user.mfa.totpEnabled || user.mfa.emailOtpEnabled;
  if (requiresMfaVerification && !session.mfaVerified) {
    res.status(403).json({ error: 'Multifactor verification is required for this session.' });
    return;
  }

  // Update lastActiveAt periodically (throttle writes to >30s intervals)
  if (Date.now() - session.lastActiveAt > 30_000) {
    await mutateDatabase((draft) => {
      const target = draft.sessions.find((s) => s.id === session.id);
      if (target) {
        target.lastActiveAt = Date.now();
      }
    });
  }

  req.authUser = user;
  req.authSession = session;
  next();
}
