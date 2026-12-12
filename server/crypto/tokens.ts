import crypto from 'node:crypto';
import { getAuthSecret } from '../config/security.ts';

export interface SignedTokenClaims {
  iat: number;
  exp: number;
  jti: string;
}

function toBase64Url(input: Buffer | string): string {
  const buf = typeof input === 'string' ? Buffer.from(input, 'utf8') : input;
  return buf.toString('base64url');
}

function fromBase64Url(input: string): string {
  return Buffer.from(input, 'base64url').toString('utf8');
}

export function signToken<T extends Record<string, unknown>>(payload: T, ttlMs: number): string {
  const now = Date.now();
  const header = toBase64Url(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const bodyPayload: T & SignedTokenClaims = {
    ...payload,
    iat: now,
    exp: now + ttlMs,
    jti: crypto.randomUUID(),
  };
  const body = toBase64Url(JSON.stringify(bodyPayload));
  const signingInput = `${header}.${body}`;
  const signature = crypto
    .createHmac('sha256', getAuthSecret())
    .update(signingInput)
    .digest('base64url');

  return `${signingInput}.${signature}`;
}

export function verifyToken<T extends Record<string, unknown>>(
  token: string
): (T & SignedTokenClaims) | null {
  const parts = token.split('.');
  if (parts.length !== 3) {
    return null;
  }

  const [header, body, signature] = parts;
  if (!header || !body || !signature) {
    return null;
  }

  const signingInput = `${header}.${body}`;
  const expectedSig = crypto
    .createHmac('sha256', getAuthSecret())
    .update(signingInput)
    .digest('base64url');

  const sigBuf = Buffer.from(signature, 'utf8');
  const expectedBuf = Buffer.from(expectedSig, 'utf8');
  if (sigBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(sigBuf, expectedBuf)) {
    return null;
  }

  try {
    const decoded = JSON.parse(fromBase64Url(body)) as T & SignedTokenClaims;
    if (typeof decoded.exp !== 'number' || decoded.exp <= Date.now()) {
      return null;
    }
    return decoded;
  } catch {
    return null;
  }
}

export function hashSensitiveCode(code: string): string {
  const normalized = code.trim().toUpperCase();
  const salt = crypto.randomBytes(16).toString('hex');
  const digest = crypto.createHash('sha256').update(`${salt}:${normalized}`).digest('hex');
  return `sha256$${salt}$${digest}`;
}

export function verifySensitiveCode(code: string, storedHash: string): boolean {
  const parts = storedHash.split('$');
  if (parts.length !== 3 || parts[0] !== 'sha256') {
    return false;
  }

  const [, salt, expectedHex] = parts;
  const normalized = code.trim().toUpperCase();
  const actualHex = crypto.createHash('sha256').update(`${salt}:${normalized}`).digest('hex');

  const actualBuf = Buffer.from(actualHex, 'hex');
  const expectedBuf = Buffer.from(expectedHex, 'hex');
  if (actualBuf.length !== expectedBuf.length) {
    return false;
  }

  return crypto.timingSafeEqual(actualBuf, expectedBuf);
}

const BACKUP_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

export function generateBackupCodes(count = 8): string[] {
  const codes: string[] = [];
  for (let i = 0; i < count; i++) {
    let raw = '';
    for (let j = 0; j < 8; j++) {
      raw += BACKUP_ALPHABET[crypto.randomInt(0, BACKUP_ALPHABET.length)];
    }
    codes.push(`${raw.slice(0, 4)}-${raw.slice(4)}`);
  }
  return codes;
}

export function generateNumericOtp(digits = 6): string {
  const max = 10 ** digits;
  return String(crypto.randomInt(0, max)).padStart(digits, '0');
}
